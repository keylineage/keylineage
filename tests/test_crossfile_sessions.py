"""Cross-file HTTP sessions: exported Python and JS/TS HTTP sessions resolved across files."""

from __future__ import annotations

import json

from conftest import edges, write_tree

from keylineage.model import Facts, SessionCallForm, SessionKey, SessionMade, SessionUse
from keylineage.scan import _merge_facts, scan

ENDPOINT = "endpoint:GET:api.example.com/v1/items"
POST_ENDPOINT = "endpoint:POST:api.example.com/v1/items"
HOST = "host:api.example.com"


def sent_edges(document: dict, target: str) -> list[tuple[str, str, int, dict]]:
    """Return sorted `(src, file, line, attrs)` tuples for `sent-to` edges reaching `target`."""
    return sorted(
        (edge["src"], place["file"], place["line"], edge["attrs"])
        for edge in edges(document, "sent-to", target)
        for place in edge["evidence"]
    )


def test_python_httpx_client_and_async_client_crossfile_verbs_and_request(tmp_path):
    files = {
        "app/http_client.py": (
            "import os\n"
            "import httpx\n"
            "api = httpx.Client(\n"
            '    base_url="https://api.example.com",\n'
            '    headers={"Authorization": f"Bearer {os.environ[\'API_KEY\']}"},\n'
            ")\n"
            "async_api = httpx.AsyncClient(\n"
            '    base_url="https://api.example.com",\n'
            '    auth=("user", os.environ["BASIC_PASS"]),\n'
            ")\n"
        ),
        "app/worker.py": (
            "from app.http_client import api, async_api\n"
            "def run():\n"
            '    api.get("/v1/items")\n'
            '    api.request("POST", "/v1/items")\n'
            '    api.request(method_var, "/v1/items")\n'
            "async def arun():\n"
            '    await async_api.get("/v1/items")\n'
        ),
    }
    doc = scan(write_tree(tmp_path, files))

    assert sent_edges(doc, ENDPOINT) == [
        (
            "env:.:API_KEY",
            "app/worker.py",
            3,
            {
                "made_in": "app/http_client.py",
                "through": "httpx.Client().get(headers[Authorization]",
            },
        ),
        (
            "env:.:BASIC_PASS",
            "app/worker.py",
            7,
            {"made_in": "app/http_client.py", "through": "httpx.AsyncClient().get(auth[password]"},
        ),
    ]
    assert sent_edges(doc, POST_ENDPOINT) == [
        (
            "env:.:API_KEY",
            "app/worker.py",
            4,
            {
                "made_in": "app/http_client.py",
                "through": "httpx.Client().request(headers[Authorization]",
            },
        )
    ]
    assert sent_edges(doc, "endpoint:*:api.example.com/v1/items") == [
        (
            "env:.:API_KEY",
            "app/worker.py",
            5,
            {
                "made_in": "app/http_client.py",
                "through": "httpx.Client().request(headers[Authorization]",
            },
        )
    ]
    assert any(e["src"] == ENDPOINT and e["dst"] == HOST for e in edges(doc, "on"))


def test_python_fastapi_route_calls_and_serves_match_and_mismatch(tmp_path):
    tree = write_tree(
        tmp_path,
        {
            "caller/.git/HEAD": "",
            "caller/clients.py": (
                "import os\n"
                "import httpx\n"
                "billing = httpx.Client(\n"
                '    base_url="https://billing.internal",\n'
                '    headers={"X-API-Key": os.environ["BILLING_KEY"]},\n'
                ")\n"
            ),
            "caller/app.py": (
                "from fastapi import FastAPI\n"
                "from clients import billing\n"
                "app = FastAPI()\n"
                '@app.post("/charge")\n'
                "def charge():\n"
                '    return billing.post("/v1/charges")\n'
                '@app.get("/status")\n'
                "def status():\n"
                '    return billing.get("/v1/status")\n'
            ),
            "caller/deploy.yaml": "BILLING_KEY: '{{resolve:secretsmanager:prod/billing-a}}'\n",
            "billing/.git/HEAD": "",
            "billing/server.py": (
                "import os\n"
                "from fastapi import FastAPI\n"
                "app = FastAPI()\n"
                '@app.post("/v1/charges")\n'
                "def create_charge():\n"
                '    return os.environ["CHARGE_KEY"]\n'
                '@app.get("/v1/status")\n'
                "def get_status():\n"
                '    return os.environ["STATUS_KEY"]\n'
            ),
            "billing/deploy.yaml": (
                "CHARGE_KEY: '{{resolve:secretsmanager:prod/billing-b}}'\n"
                "STATUS_KEY: '{{resolve:secretsmanager:prod/billing-a}}'\n"
            ),
        },
    )
    doc = scan(tree, serves=["billing.internal=billing"])
    ep_post = "endpoint:POST:billing.internal/v1/charges"
    ep_get = "endpoint:GET:billing.internal/v1/status"
    assert sent_edges(doc, ep_post) == [
        (
            "env:caller:BILLING_KEY",
            "caller/app.py",
            6,
            {"made_in": "caller/clients.py", "through": "httpx.Client().post(headers[X-API-Key]"},
        )
    ]
    call_edges = edges(doc, "calls", ep_post)
    assert len(call_edges) == 1
    assert call_edges[0]["src"] == "route:caller:POST:/charge"
    assert call_edges[0]["attrs"]["key"] == "env:caller:BILLING_KEY"

    assert any(
        e["src"] == ep_post for e in edges(doc, "served-by", "route:billing:POST:/v1/charges")
    )
    assert any(e["src"] == ep_get for e in edges(doc, "served-by", "route:billing:GET:/v1/status"))
    mismatches = [g for g in doc["gaps"] if g["kind"] == "key-mismatch"]
    assert [g["node"] for g in mismatches] == [ep_post]


def test_python_requests_session_mutations_and_send_prepared(tmp_path):
    files = {
        "app/sessions.py": (
            "import os\n"
            "import requests\n"
            "s = requests.Session()\n"
            's.headers.update({"X-Api-Key": os.environ["UPD_KEY"]})\n'
            's.headers["Authorization"] = f"Bearer {os.environ[\'SUB_KEY\']}"\n'
            "s2 = requests.Session()\n"
            's2.headers = {"X-Token": os.environ["ASSIGN_KEY"]}\n'
            's2.auth = ("svc", os.environ["AUTH_KEY"])\n'
        ),
        "app/use.py": (
            "import os\n"
            "import requests\n"
            "from app.sessions import s, s2\n"
            "def run():\n"
            '    s.get("https://api.example.com/v1/items")\n'
            '    s2.get("https://api.example.com/v1/items")\n'
            "    req = requests.Request(\n"
            '        "POST",\n'
            '        "https://api.example.com/v1/items",\n'
            '        headers={"X-Extra-Key": os.environ["REQ_KEY"]},\n'
            "    )\n"
            "    s.send(req.prepare())\n"
            "    s.send(unknown_req)\n"
            "    s.close()\n"
            '    s.headers.get("Authorization")\n'
            '    s.get.get("https://api.example.com/v1/bogus")\n'
        ),
    }
    doc = scan(write_tree(tmp_path, files))

    assert not sent_edges(doc, "endpoint:GET:api.example.com/v1/bogus")

    get_keys = {src for src, _, _, _ in sent_edges(doc, ENDPOINT)}
    assert get_keys == {
        "env:.:UPD_KEY",
        "env:.:SUB_KEY",
        "env:.:ASSIGN_KEY",
        "env:.:AUTH_KEY",
    }
    post_keys = {src for src, _, _, _ in sent_edges(doc, POST_ENDPOINT)}
    assert post_keys == {"env:.:UPD_KEY", "env:.:SUB_KEY", "env:.:REQ_KEY"}
    assert all(
        attrs["made_in"] == "app/sessions.py" for _, _, _, attrs in sent_edges(doc, POST_ENDPOINT)
    )


def test_python_aiohttp_urllib3_and_http_client_sessions(tmp_path):
    files = {
        "app/clients.py": (
            "import http.client\n"
            "import os\n"
            "import aiohttp\n"
            "import urllib3\n"
            'aio = aiohttp.ClientSession(base_url="https://api.example.com", headers={"X-API-Key": os.environ["AIO_KEY"]})\n'
            'pool = urllib3.PoolManager(headers={"X-API-Key": os.environ["U3_KEY"]})\n'
            'hpool = urllib3.HTTPSConnectionPool("api.example.com", headers={"X-API-Key": os.environ["HP_KEY"]})\n'
            'conn = http.client.HTTPSConnection("api.example.com")\n'
        ),
        "app/use.py": (
            "import os\n"
            "from app.clients import aio, pool, hpool, conn\n"
            "async def run():\n"
            '    await aio.get("/v1/items")\n'
            '    pool.request("GET", "https://api.example.com/v1/items")\n'
            '    hpool.request("GET", "/v1/items")\n'
            '    conn.request("GET", "/v1/items", headers={"Authorization": os.environ["HC_KEY"]})\n'
        ),
    }
    doc = scan(write_tree(tmp_path, files))
    keys = {src for src, _, _, _ in sent_edges(doc, ENDPOINT)}
    assert keys == {"env:.:AIO_KEY", "env:.:U3_KEY", "env:.:HP_KEY", "env:.:HC_KEY"}


def test_python_call_site_override_and_header_helper_composition(tmp_path):
    files = {
        "app/headers.py": (
            "import os\n"
            "def auth_headers():\n"
            '    return {"Authorization": f"Bearer {os.environ[\'HELPER_KEY\']}"}\n'
            'SHARED_HDRS = {"X-API-Key": os.environ["DICT_KEY"]}\n'
        ),
        "app/session.py": (
            "import os\n"
            "import httpx\n"
            "api = httpx.Client(\n"
            '    base_url="https://api.example.com",\n'
            '    headers={"Authorization": f"Bearer {os.environ[\'SESSION_KEY\']}"},\n'
            ")\n"
            'plain = httpx.Client(base_url="https://api.example.com")\n'
        ),
        "app/use.py": (
            "import os\n"
            "import app.headers as hdr_mod\n"
            "from app.headers import auth_headers\n"
            "from app.session import api, plain\n"
            "def run():\n"
            '    api.get("/v1/override", headers={"authorization": os.environ["CALL_KEY"]}, params={"api_key": os.environ["Q_KEY"]})\n'
            '    plain.get("/v1/helper", headers=auth_headers())\n'
            '    plain.get("/v1/dict", headers=hdr_mod.SHARED_HDRS)\n'
            '    plain.get("/v1/missing", headers=hdr_mod.NO_SUCH_HELPER)\n'
        ),
    }
    doc = scan(write_tree(tmp_path, files))

    # Case-insensitive override: CALL_KEY replaces SESSION_KEY for authorization
    override_keys = {
        src for src, _, _, _ in sent_edges(doc, "endpoint:GET:api.example.com/v1/override")
    }
    assert override_keys == {"env:.:CALL_KEY", "env:.:Q_KEY"}

    # Header helper function & module-attribute dict resolved, opaque-headers suppressed
    assert sent_edges(doc, "endpoint:GET:api.example.com/v1/helper") == [
        (
            "env:.:HELPER_KEY",
            "app/use.py",
            7,
            {"made_in": "app/session.py", "through": "httpx.Client().get(headers[Authorization]"},
        )
    ]
    assert sent_edges(doc, "endpoint:GET:api.example.com/v1/dict") == [
        (
            "env:.:DICT_KEY",
            "app/use.py",
            8,
            {"made_in": "app/session.py", "through": "httpx.Client().get(headers[X-API-Key]"},
        )
    ]
    # Unresolved helper emits opaque-headers diagnostic only for line 9
    opaque_lines = [
        u["line"]
        for u in doc["unresolved"]
        if u["reason"] == "an HTTP call passes headers that cannot be read statically"
    ]
    assert opaque_lines == [9]


def test_python_header_helper_ambiguous_module_falls_back_to_unresolved(tmp_path):
    files = {
        "a/hdrs.py": 'import os\nH = {"Authorization": os.environ["A_KEY"]}\n',
        "b/hdrs.py": 'import os\nH = {"Authorization": os.environ["B_KEY"]}\n',
        "app/session.py": 'import httpx\nplain = httpx.Client(base_url="https://api.example.com")\n',
        "app/use.py": (
            'from hdrs import H\nfrom app.session import plain\nplain.get("/v1/items", headers=H)\n'
        ),
    }
    doc = scan(write_tree(tmp_path, files))
    assert not sent_edges(doc, ENDPOINT)
    assert any(
        u["reason"] == "an HTTP call passes headers that cannot be read statically"
        and u["line"] == 3
        for u in doc["unresolved"]
    )


def test_python_reexports_aliases_submodule_and_cross_repo_isolation(tmp_path):
    files = {
        "repo1/.git/HEAD": "",
        "repo1/pkg/__init__.py": "",
        "repo1/pkg/raw.py": (
            "import os\n"
            "import httpx\n"
            'client = httpx.Client(base_url="https://api.example.com", headers={"X-API-Key": os.environ["K1"]})\n'
        ),
        "repo1/pkg/h1.py": "from .raw import client\n",
        "repo1/pkg/h2.py": "from .h1 import client\n",
        "repo1/pkg/h3.py": "from .h2 import client\n",
        "repo1/pkg/h4.py": "from .h3 import client\n",
        "repo1/pkg/h5.py": "from .h4 import client\n",
        "repo1/pkg/h6.py": "from .h5 import client\n",
        "repo1/use.py": (
            "import pkg.raw as m\n"
            "from pkg import raw\n"
            "from pkg.h4 import client as ok_client\n"
            "from pkg.h6 import client as far_client\n"
            'm.client.get("/v1/items")\n'
            'raw.client.get("/v1/items")\n'
            'ok_client.get("/v1/items")\n'
            'far_client.get("/v1/items")\n'
        ),
        "repo2/.git/HEAD": "",
        "repo2/use.py": ('from pkg.raw import client\nclient.get("/v1/items")\n'),
    }
    doc = scan(write_tree(tmp_path, files))
    lines = sorted(line for _, file, line, _ in sent_edges(doc, ENDPOINT) if file == "repo1/use.py")
    assert lines == [5, 6, 7]
    assert not any(file == "repo2/use.py" for _, file, _, _ in sent_edges(doc, ENDPOINT))
    too_far = [
        u
        for u in doc["unresolved"]
        if u["file"] == "repo1/use.py" and u["line"] == 8 and "more files" in u["reason"]
    ]
    assert len(too_far) == 1


def test_python_several_ambiguous_module_deduplicates_unresolved(tmp_path):
    files = {
        "a/http_mod.py": (
            "import os, httpx\n"
            'api = httpx.Client(base_url="https://api.example.com", headers={"X-API-Key": os.environ["K1"]})\n'
        ),
        "b/http_mod.py": (
            "import os, httpx\n"
            'api = httpx.Client(base_url="https://api.example.com", headers={"X-API-Key": os.environ["K2"]})\n'
        ),
        "app/use.py": ('from http_mod import api\napi.get("/v1/items")\n'),
    }
    doc = scan(write_tree(tmp_path, files))
    several = [u for u in doc["unresolved"] if u["file"] == "app/use.py" and u["line"] == 2]
    assert len(several) == 1
    assert "more than one file" in several[0]["reason"]


def test_python_imported_sdk_client_with_verb_name_does_not_crash_session_resolver(tmp_path):
    files = {
        "app/clients.py": (
            "import os\n"
            "from openai import OpenAI\n"
            'client = OpenAI(api_key=os.environ["OPENAI_API_KEY"])\n'
        ),
        "app/use.py": ('from app.clients import client\nclient.get("/v1/models")\n'),
    }
    doc = scan(write_tree(tmp_path, files))
    assert sent_edges(doc, "operation:openai:get") == [
        (
            "env:.:OPENAI_API_KEY",
            "app/use.py",
            2,
            {"made_in": "app/clients.py", "through": "OpenAI(api_key"},
        )
    ]


def test_js_axios_create_verbs_request_direct_defaults_and_tsconfig_route(tmp_path):
    files = {
        "tsconfig.json": json.dumps({"compilerOptions": {"paths": {"@/*": ["./src/*"]}}}),
        "src/lib/http.ts": (
            'import axios from "axios";\n'
            "export const api = axios.create({\n"
            '  baseURL: "https://api.example.com",\n'
            "  headers: { Authorization: `Bearer ${process.env.API_TOKEN}` },\n"
            "});\n"
            'api.defaults.headers.common["X-Secondary-Key"] = process.env.SEC_KEY;\n'
        ),
        "src/app/items/route.ts": (
            'import { api } from "@/lib/http";\n'
            "export async function GET() {\n"
            '  await api.get("/v1/items");\n'
            '  await api.post("/v1/items", { api_key: process.env.BODY_KEY }, { headers: { authorization: process.env.OVERRIDE_TOKEN } });\n'
            '  await api.request({ method: "PUT", url: "/v1/items" });\n'
            '  await api({ method: "DELETE", url: "/v1/items" });\n'
            '  await api("/v1/direct", { headers: { "X-Call-Key": process.env.CALL_KEY } });\n'
            "  return Response.json({ ok: true });\n"
            "}\n"
        ),
    }
    doc = scan(write_tree(tmp_path, files))

    assert {src for src, _, _, _ in sent_edges(doc, ENDPOINT)} == {
        "env:.:API_TOKEN",
        "env:.:SEC_KEY",
    }
    assert all(
        attrs["made_in"] == "src/lib/http.ts" for _, _, _, attrs in sent_edges(doc, ENDPOINT)
    )
    # POST overrides Authorization case-insensitively and adds body key + keeps SEC_KEY
    assert {src for src, _, _, _ in sent_edges(doc, POST_ENDPOINT)} == {
        "env:.:OVERRIDE_TOKEN",
        "env:.:BODY_KEY",
        "env:.:SEC_KEY",
    }
    assert {src for src, _, _, _ in sent_edges(doc, "endpoint:PUT:api.example.com/v1/items")} == {
        "env:.:API_TOKEN",
        "env:.:SEC_KEY",
    }
    assert {
        src for src, _, _, _ in sent_edges(doc, "endpoint:DELETE:api.example.com/v1/items")
    } == {"env:.:API_TOKEN", "env:.:SEC_KEY"}
    assert {src for src, _, _, _ in sent_edges(doc, "endpoint:GET:api.example.com/v1/direct")} == {
        "env:.:API_TOKEN",
        "env:.:SEC_KEY",
        "env:.:CALL_KEY",
    }
    # Route calls edge attached
    assert any(
        e["src"] == "route:.:GET:/items" and e["dst"] == ENDPOINT for e in edges(doc, "calls")
    )


def test_js_got_ky_default_export_namespace_reexport_and_base_override(tmp_path):
    files = {
        "lib/gotClient.ts": (
            'import got from "got";\n'
            "export default got.extend({\n"
            '  prefixUrl: "https://got.example.com",\n'
            '  headers: { "X-API-Key": process.env.GOT_KEY },\n'
            "});\n"
        ),
        "lib/kyClient.ts": (
            'import ky from "ky";\n'
            "export const kyApi = ky.create({\n"
            '  prefixUrl: "https://ky.example.com",\n'
            "  headers: { Authorization: `Bearer ${process.env.KY_KEY}` },\n"
            "});\n"
            "const localOnly = ky.extend({ prefixUrl: 'https://unused.example.com' });\n"
        ),
        "lib/index.ts": 'export * from "./kyClient";\n',
        "use.ts": (
            'import gotApi from "./lib/gotClient";\n'
            'import * as http from "./lib/kyClient";\n'
            'import { kyApi } from "./lib/index";\n'
            'gotApi.get("/v1/a", { searchParams: { api_key: process.env.Q_KEY } });\n'
            'gotApi("/v1/b", { prefixUrl: "https://override.example.com" });\n'
            'http.kyApi("/v1/ns");\n'
            'http.kyApi.put("/v1/ns-put");\n'
            'kyApi.get("/v1/reexport");\n'
            'kyApi.request({ url: "/v1/ignored" });\n'
            "new SomeClass();\n"
        ),
    }
    doc = scan(write_tree(tmp_path, files))

    assert {src for src, _, _, _ in sent_edges(doc, "endpoint:GET:got.example.com/v1/a")} == {
        "env:.:GOT_KEY",
        "env:.:Q_KEY",
    }
    assert {src for src, _, _, _ in sent_edges(doc, "endpoint:GET:override.example.com/v1/b")} == {
        "env:.:GOT_KEY"
    }
    assert {src for src, _, _, _ in sent_edges(doc, "endpoint:GET:ky.example.com/v1/ns")} == {
        "env:.:KY_KEY"
    }
    assert {src for src, _, _, _ in sent_edges(doc, "endpoint:PUT:ky.example.com/v1/ns-put")} == {
        "env:.:KY_KEY"
    }
    assert {src for src, _, _, _ in sent_edges(doc, "endpoint:GET:ky.example.com/v1/reexport")} == {
        "env:.:KY_KEY"
    }
    # ky does not support .request(config), so no edge for /v1/ignored
    assert not sent_edges(doc, "endpoint:GET:ky.example.com/v1/ignored")


def test_js_zod_schema_key_in_exported_session(tmp_path):
    files = {
        "lib/http.ts": (
            'import axios from "axios";\n'
            'import { z } from "zod";\n'
            "const env = z.object({ ZOD_API_KEY: z.string() }).parse(process.env);\n"
            "export const api = axios.create({\n"
            '  baseURL: "https://api.example.com",\n'
            '  headers: { "X-API-Key": env.ZOD_API_KEY },\n'
            "});\n"
        ),
        "use.ts": ('import { api } from "./lib/http";\napi.get("/v1/items");\n'),
    }
    doc = scan(write_tree(tmp_path, files))
    assert sent_edges(doc, ENDPOINT) == [
        (
            "env:.:ZOD_API_KEY",
            "use.ts",
            2,
            {"made_in": "lib/http.ts", "through": "axios.create().get(headers[X-API-Key]"},
        )
    ]


def test_zero_custody_literals_empty_computed_opaque_dynamic_url_and_no_file(tmp_path):
    py_secret = "sk-live-secret-do-not-leak-py-99999999"
    js_secret = "sk-live-secret-do-not-leak-js-88888888"
    files = {
        "py/sessions.py": (
            "import httpx\n"
            f'lit_sess = httpx.Client(base_url="https://api.example.com", headers={{"Authorization": "{py_secret}", "X-Empty-Key": ""}})\n'
            'comp_sess = httpx.Client(base_url="https://api.example.com", headers={"X-API-Key": make_key()})\n'
            'op_sess = httpx.Client(base_url="https://api.example.com", headers=dyn_hdrs(), auth=dyn_auth())\n'
        ),
        "py/use.py": (
            "from fastapi import FastAPI\n"
            "from py.sessions import lit_sess, comp_sess, op_sess\n"
            "app = FastAPI()\n"
            '@app.get("/test")\n'
            "def handler():\n"
            '    lit_sess.get("/v1/lit")\n'
            "    lit_sess.get(dynamic_url)\n"
            '    comp_sess.get("/v1/comp")\n'
            '    op_sess.get("/v1/opaque")\n'
            f'    op_sess.get("/v1/call-lit", headers={{"X-API-Key": "{py_secret}"}})\n'
        ),
        "js/http.ts": (
            'import axios from "axios";\n'
            f'export const api = axios.create({{ baseURL: "https://api.example.com", headers: {{ Authorization: "{js_secret}", "X-Empty-Key": "" }} }});\n'
            'export const compApi = axios.create({ baseURL: "https://api.example.com", headers: { "X-API-Key": computeKey() } });\n'
        ),
        "js/use.ts": (
            'import { api, compApi } from "./http";\n'
            'import { api as missing } from "@missing/http";\n'
            'api.get("/v1/js-lit");\n'
            'compApi.get("/v1/js-comp");\n'
            'missing("/v1/no-file");\n'
        ),
    }
    doc = scan(write_tree(tmp_path, files))
    serialized = json.dumps(doc)
    assert py_secret not in serialized
    assert js_secret not in serialized

    # Session-level literal -> value-in-code from session.file with evidence at use.file
    py_vic = edges(doc, "value-in-code", "endpoint:GET:api.example.com/v1/lit")
    assert len(py_vic) == 1
    assert py_vic[0]["src"] == "file:py/sessions.py"
    assert py_vic[0]["evidence"][0]["file"] == "py/use.py"
    assert py_vic[0]["evidence"][0]["line"] == 6

    # Call-site literal -> value-in-code from use.file
    call_vic = edges(doc, "value-in-code", "endpoint:GET:api.example.com/v1/call-lit")
    assert len(call_vic) == 1
    assert call_vic[0]["src"] == "file:py/use.py"
    assert call_vic[0]["evidence"][0]["line"] == 10

    # JS session-level literal -> value-in-code from js/http.ts
    js_vic = edges(doc, "value-in-code", "endpoint:GET:api.example.com/v1/js-lit")
    assert len(js_vic) == 1
    assert js_vic[0]["src"] == "file:js/http.ts"

    # Unresolved diagnostics: dynamic URL, computed key, opaque auth, opaque headers (suppressed on line 10), NO_FILE
    reasons_by_line = {(u["file"], u["line"], u["reason"]) for u in doc["unresolved"]}
    assert ("py/use.py", 7, "a key is sent to a URL that is not written out") in reasons_by_line
    assert (
        "py/use.py",
        8,
        "the key passed here is computed or comes from further away",
    ) in reasons_by_line
    assert (
        "py/use.py",
        9,
        "an HTTP call passes auth that cannot be read statically",
    ) in reasons_by_line
    assert (
        "py/use.py",
        9,
        "an HTTP call passes headers that cannot be read statically",
    ) in reasons_by_line
    # Line 10 has concrete call-site header -> opaque headers suppressed, opaque auth still reported
    assert (
        "py/use.py",
        10,
        "an HTTP call passes headers that cannot be read statically",
    ) not in reasons_by_line
    assert (
        "py/use.py",
        10,
        "an HTTP call passes auth that cannot be read statically",
    ) in reasons_by_line
    assert (
        "js/use.ts",
        4,
        "the key passed here is computed or comes from further away",
    ) in reasons_by_line
    assert any(
        u["file"] == "js/use.ts" and u["line"] == 5 and "tsconfig.json" in u["reason"]
        for u in doc["unresolved"]
    )
    # key-in-file gap emitted for literal keys
    assert any(g["kind"] == "key-in-file" for g in doc["gaps"])


def test_merge_facts_merges_sessions_made_and_session_uses():
    target = Facts()
    source = Facts()
    sm = SessionMade(
        ".",
        "a.py",
        "api",
        "httpx.Client()",
        "",
        "https://api.example.com",
        (SessionKey("headers[X-API-Key]", "literal"),),
    )
    su = SessionUse(
        ".",
        "b.py",
        10,
        "python",
        "a",
        "api",
        ("get",),
        (),
        (SessionCallForm("", "get", "GET", "/v1/items"),),
    )
    source.sessions_made.append(sm)
    source.session_uses.append(su)
    _merge_facts(target, source)
    assert target.sessions_made == [sm]
    assert target.session_uses == [su]


def test_python_session_key_written_as_an_or_carries_each_read_to_another_file(tmp_path):
    # `os.getenv("A") or os.getenv("B")`: the environment picks which is sent, so a call another
    # file makes on the session carries both, not the first alone.
    files = {
        "app/http_client.py": (
            "import os\n"
            "import httpx\n"
            "api = httpx.Client(\n"
            '    base_url="https://api.example.com",\n'
            '    headers={"Authorization": os.getenv("SESSION_PRIMARY") or os.getenv("SESSION_LEGACY")},\n'
            ")\n"
        ),
        "app/worker.py": (
            'from app.http_client import api\ndef run():\n    api.get("/v1/items")\n'
        ),
    }
    doc = scan(write_tree(tmp_path, files))

    assert [(src, file, line) for src, file, line, _ in sent_edges(doc, ENDPOINT)] == [
        ("env:.:SESSION_LEGACY", "app/worker.py", 3),
        ("env:.:SESSION_PRIMARY", "app/worker.py", 3),
    ]
