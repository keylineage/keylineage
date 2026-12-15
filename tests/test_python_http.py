"""Tests for expanded Python HTTP/API call tracking and shared key-header detection."""

from __future__ import annotations

from pathlib import Path

import pytest
from conftest import edges, write_tree

from keylineage.readers import python
from keylineage.scan import scan


def sent(document: dict) -> list[tuple[str, str]]:
    return sorted((e["src"], e["dst"]) for e in edges(document, "sent-to"))


def test_python_url_resolution_variables_constants_concat_format_percent_urljoin_query(
    tmp_path: Path,
):
    root = write_tree(
        tmp_path,
        {
            "app.py": """\
import os
import urllib.parse
import requests

BASE = "https://api.example.com"
PATH = "/v1/items"
FIXED = "https://fixed.example.com/v1/put"

def run(item_id, dyn_a, dyn_b):
    k1 = os.environ["K1"]
    k2 = os.environ["K2"]
    k3 = os.environ["K3"]
    k4 = os.environ["K4"]
    k5 = os.environ["K5"]
    k6 = os.environ["K6"]
    k7 = os.environ["K7"]
    k8 = os.environ["K8"]
    k9 = os.environ["K9"]
    k10 = os.environ["K10"]
    k11 = os.environ["K11"]
    k12 = os.environ["K12"]

    requests.put(FIXED, headers={"Authorization": f"Bearer {k1}"})
    requests.put(f"{BASE}{PATH}/{item_id}", headers={"Authorization": f"Bearer {k2}"})
    requests.put(BASE + "/v2/" + item_id, headers={"Authorization": f"Bearer {k3}"})
    requests.put(dyn_a + "/v2", headers={"Authorization": f"Bearer {k4}"})
    requests.put(dyn_a + dyn_b, headers={"Authorization": f"Bearer {k5}"})
    requests.put("https://fmt.example.com/{}/items/{0}/{id}".format(item_id, id=item_id), headers={"Authorization": f"Bearer {k6}"})
    requests.put("{}/v1/tail".format(BASE), headers={"Authorization": f"Bearer {k6}"})
    requests.put("https://fmtbad.example.com/{unclosed".format(item_id), headers={"Authorization": f"Bearer {k7}"})
    requests.put("https://fmtmiss.example.com/{}/{5}/{missing}".format(item_id), headers={"Authorization": f"Bearer {k8}"})
    requests.put("https://pct.example.com/100%%/%s/%s" % (item_id, item_id), headers={"Authorization": f"Bearer {k9}"})
    requests.put("%s/v1/tail" % BASE, headers={"Authorization": f"Bearer {k9}"})
    requests.put("https://pctd.example.com/%(id)s/%(miss)s" % {"id": item_id}, headers={"Authorization": f"Bearer {k10}"})
    requests.put(urllib.parse.urljoin(BASE, "/v3/put"), headers={"Authorization": f"Bearer {k11}"})
    requests.put(urllib.parse.urljoin(BASE, f"/v3/{item_id}"), headers={"Authorization": f"Bearer {k11}"})
    requests.put(f"https://q.example.com/v1?api_key={k12}")
    requests.put("https://pct1.example.com/%s" % item_id, headers={"Authorization": f"Bearer {k9}"})
    requests.put("https://pct2.example.com/%s/%s" % (item_id,), headers={"Authorization": f"Bearer {k9}"})
    requests.put(urllib.parse.urljoin(BASE, item_id), headers={"Authorization": f"Bearer {k11}"})
""",
        },
    )
    document = scan(root)
    pairs = sent(document)
    assert ("env:.:K1", "endpoint:PUT:fixed.example.com/v1/put") in pairs
    assert ("env:.:K2", "endpoint:PUT:api.example.com/v1/items/{}") in pairs
    assert ("env:.:K3", "endpoint:PUT:api.example.com/v2/{}") in pairs
    assert ("env:.:K6", "endpoint:PUT:fmt.example.com/{}/items/{}/{}") in pairs
    assert ("env:.:K8", "endpoint:PUT:fmtmiss.example.com/{}/{}/{}") in pairs
    assert ("env:.:K9", "endpoint:PUT:pct.example.com/100%/{}/{}") in pairs
    assert ("env:.:K9", "endpoint:PUT:pct1.example.com/{}") in pairs
    assert ("env:.:K9", "endpoint:PUT:pct2.example.com/{}/{}") in pairs
    assert ("env:.:K10", "endpoint:PUT:pctd.example.com/{}/{}") in pairs
    assert ("env:.:K11", "endpoint:PUT:api.example.com/v3/put") in pairs
    assert ("env:.:K11", "endpoint:PUT:api.example.com/v3/{}") in pairs
    assert ("env:.:K12", "endpoint:PUT:q.example.com/v1") in pairs
    # Unresolved URLs (dyn_a + "/v2", dyn_a + dyn_b, invalid format string, urljoin with dynamic rel)
    assert any(u["text"] == "requests.put(headers[Authorization])" for u in document["unresolved"])


def test_python_auth_headers_formatting_dicts_helpers_and_self_fields(tmp_path: Path):
    root = write_tree(
        tmp_path,
        {
            "app.py": """\
import base64
import os
import requests
from requests.auth import HTTPBasicAuth
import httpx
import aiohttp

def top_headers():
    return {"X-Vault-Token": os.environ["VAULT_TOK"]}

def ignored_with_args(x):
    return {"Authorization": x}

def ignored_two_returns(flag):
    if flag:
        return {"Authorization": os.environ["UNUSED"]}
    return {}

def dup_helper():
    return {"Authorization": os.environ["DUP1"]}

def dup_helper():
    return {"Authorization": os.environ["DUP2"]}

class ApiClient:
    def __init__(self):
        self.base_url = "https://cls.example.com"
        self.api_key = os.environ["CLS_KEY"]
        self.auth_hdr = "Bearer " + os.environ["CLS_HDR"]
        self.headers = {"DD-API-KEY": self.api_key}
        self.auth = (os.environ["CLS_USER_KEY"], "")
        self.session = requests.Session()
        self.session.headers = {"PRIVATE-TOKEN": os.environ["SESS_ASSIGN"]}
        self.session.auth = HTTPBasicAuth("svc", os.environ["SESS_AUTH"])
        self.reassigned = "a"
        self.reassigned = "b"

    def _headers(self):
        return {"X-Custom-Secret": self.api_key}

    def push(self):
        requests.put(self.base_url, headers=self.headers)
        requests.put(f"{self.base_url}/v1/a", headers=self.headers)
        requests.put(f"{self.base_url}/v1/b", headers=self._headers())
        requests.put(f"{self.base_url}/v1/c", headers={"Authorization": self.auth_hdr})
        requests.put(f"{self.base_url}/v1/d", auth=self.auth)
        self.session.put(f"{self.base_url}/v1/e")
        requests.put(f"{self.base_url}/v1/f", headers={"Authorization": self.missing_attr})
        requests.put(f"{self.base_url}/v1/g", headers=self.missing_headers)
        requests.put(f"{self.base_url}/v1/h", auth=self.missing_auth)
        requests.put(f"{self.missing_base}/v1/i", headers={"Authorization": self.api_key})

def misc():
    k_add = os.environ["K_ADD"]
    k_fmt = os.environ["K_FMT"]
    k_pct = os.environ["K_PCT"]
    k_pct_t = os.environ["K_PCT_T"]
    k_pct_d = os.environ["K_PCT_D"]
    k_b64 = os.environ["K_B64"]
    k_var = os.environ["K_VAR"]
    k_pw = os.environ["K_PW"]
    k_basic = os.environ["K_BASIC"]
    k_httpx = os.environ["K_HTTPX"]
    k_aio = os.environ["K_AIO"]
    k_mut = os.environ["K_MUT"]
    k_upd = os.environ["K_UPD"]
    k_kw = os.environ["K_KW"]
    k_pairs = os.environ["K_PAIRS"]
    k_spread = os.environ["K_SPREAD"]

    hdr_var = f"Bearer {k_var}"
    encoded = base64.b64encode(f"user:{k_b64}".encode()).decode()
    requests.put("https://a.example.com/1", headers={"Authorization": "Bearer " + k_add})
    requests.put("https://a.example.com/2", headers={"Authorization": "Bearer {}".format(k_fmt)})
    requests.put("https://a.example.com/3", headers={"Authorization": "Bearer %s" % k_pct})
    requests.put("https://a.example.com/4", headers={"Authorization": "%s %s" % ("Bearer", k_pct_t)})
    requests.put("https://a.example.com/5", headers={"Authorization": "Bearer %(t)s" % {"t": k_pct_d}})
    requests.put("https://a.example.com/6", headers={"Authorization": f"Basic {encoded}"})
    requests.put("https://a.example.com/7", headers={"Authorization": hdr_var})
    requests.put("https://a.example.com/8", headers={"Idempotency-Key": os.environ["NOT_KEY"]})
    requests.put("https://a.example.com/9", auth=("svc", k_pw))
    creds = HTTPBasicAuth("svc", k_basic)
    requests.put("https://a.example.com/10", auth=creds)
    httpx.put("https://a.example.com/11", auth=httpx.BasicAuth("svc", k_httpx))
    requests.put("https://a.example.com/12", auth=aiohttp.BasicAuth(login="svc", password=k_aio))
    requests.put("https://a.example.com/13", auth=("only_user", ""))
    requests.put("https://a.example.com/13b", auth=("", k_pw))
    requests.put("https://a.example.com/14", auth=unknown_auth())
    requests.put("https://a.example.com/15", headers=top_headers())
    requests.put("https://a.example.com/15b", headers=ignored_with_args(1))
    requests.put("https://a.example.com/15c", headers=other.headers())
    requests.put("https://a.example.com/15d", headers=[("not", "dict")])
    requests.put("https://a.example.com/15e", headers={non_str: k_kw})
    requests.put("https://a.example.com/16", headers=dict(Authorization=f"Bearer {k_kw}", **extra))
    requests.put("https://a.example.com/17", headers=dict([("X-Token", k_pairs), ("bad_only",)]))
    base_d = {"X-API-Key": k_spread}
    requests.put("https://a.example.com/18", headers={**base_d})
    mut = {}
    mut["Authorization"] = f"Bearer {k_mut}"
    mut.update({"X-Auth-Token": k_upd}, X_Custom_Token=k_kw)
    mut.update(X_More_Token=k_kw, **extra)
    requests.put("https://a.example.com/19", headers=mut)
    # Chain deeper than MAX_HOPS stops safely without crashing.
    a1 = k_add
    a2 = a1
    a3 = a2
    a4 = a3
    a5 = a4
    requests.put("https://a.example.com/20", headers={"Authorization": a5})
    d1 = base_d
    d2 = d1
    d3 = d2
    d4 = d3
    d5 = d4
    requests.put("https://a.example.com/21", headers=d5)
    u1 = "https://a.example.com/22"
    u2 = u1
    u3 = u2
    u4 = u3
    u5 = u4
    requests.put(u5, headers={"Authorization": k_add})
    au1 = creds
    au2 = au1
    au3 = au2
    au4 = au3
    au5 = au4
    requests.put("https://a.example.com/23", auth=au5)
""",
        },
    )
    document = scan(root)
    pairs = sent(document)
    assert ("env:.:CLS_KEY", "endpoint:PUT:cls.example.com/v1/a") in pairs
    assert ("env:.:CLS_KEY", "endpoint:PUT:cls.example.com/v1/b") in pairs
    assert ("env:.:CLS_HDR", "endpoint:PUT:cls.example.com/v1/c") in pairs
    assert ("env:.:CLS_USER_KEY", "endpoint:PUT:cls.example.com/v1/d") in pairs
    assert ("env:.:SESS_ASSIGN", "endpoint:PUT:cls.example.com/v1/e") in pairs
    assert ("env:.:SESS_AUTH", "endpoint:PUT:cls.example.com/v1/e") in pairs
    assert ("env:.:K_ADD", "endpoint:PUT:a.example.com/1") in pairs
    assert ("env:.:K_FMT", "endpoint:PUT:a.example.com/2") in pairs
    assert ("env:.:K_PCT", "endpoint:PUT:a.example.com/3") in pairs
    assert ("env:.:K_PCT_T", "endpoint:PUT:a.example.com/4") in pairs
    assert ("env:.:K_PCT_D", "endpoint:PUT:a.example.com/5") in pairs
    assert ("env:.:K_B64", "endpoint:PUT:a.example.com/6") in pairs
    assert ("env:.:K_VAR", "endpoint:PUT:a.example.com/7") in pairs
    assert not any(src == "env:.:NOT_KEY" for src, _ in pairs)
    assert ("env:.:K_PW", "endpoint:PUT:a.example.com/9") in pairs
    assert ("env:.:K_BASIC", "endpoint:PUT:a.example.com/10") in pairs
    assert ("env:.:K_HTTPX", "endpoint:PUT:a.example.com/11") in pairs
    assert ("env:.:K_AIO", "endpoint:PUT:a.example.com/12") in pairs
    assert ("env:.:VAULT_TOK", "endpoint:PUT:a.example.com/15") in pairs
    assert ("env:.:K_KW", "endpoint:PUT:a.example.com/16") in pairs
    assert ("env:.:K_PAIRS", "endpoint:PUT:a.example.com/17") in pairs
    assert ("env:.:K_SPREAD", "endpoint:PUT:a.example.com/18") in pairs
    assert ("env:.:K_MUT", "endpoint:PUT:a.example.com/19") in pairs
    assert ("env:.:K_UPD", "endpoint:PUT:a.example.com/19") in pairs


def test_python_aiohttp_urllib_urllib3_httpclient_and_prepared_requests(tmp_path: Path):
    root = write_tree(
        tmp_path,
        {
            "app.py": """\
import http.client
import os
import urllib.request
import aiohttp
import requests
import urllib3

async def with_aiohttp():
    async with aiohttp.ClientSession(
        base_url="https://aio.example.com",
        headers={"Authorization": f"Bearer {os.environ['AIO_KEY']}"},
    ) as session:
        async with session.put("/v1/sync") as resp:
            pass

def with_urllib():
    req = urllib.request.Request(
        "https://url.example.com/v1/put",
        headers={"X-API-Key": os.environ["URL_KEY"]},
        method="PUT",
    )
    req.add_header("X-Vault-Token", os.environ["URL_VAULT"])
    req.add_header("Accept", "application/json")
    urllib.request.urlopen(req)

    req_post = urllib.request.Request("https://url.example.com/v1/post", data=b"hi")
    req_post.add_unredirected_header("Authorization", os.environ["URL_POST_KEY"])
    urllib.request.urlopen(req_post)

    req_get = urllib.request.Request("https://url.example.com/v1/get", headers={"Authorization": os.environ["URL_GET_KEY"]})
    urllib.request.urlopen(req_get)

    urllib.request.urlopen(f"https://urlq.example.com/v1?api_key={os.environ['URL_Q']}")

def with_urllib3(dyn_host):
    urllib3.request("PUT", "https://u3.example.com/v1/direct", headers={"Authorization": os.environ["U3_DIRECT"]})
    pm = urllib3.PoolManager(headers={"X-API-Key": os.environ["U3_PM"]})
    pm.request("POST", "https://u3.example.com/v1/pm")
    pool = urllib3.HTTPSConnectionPool("pool.example.com")
    pool.request("PUT", "/v1/pool", headers={"Authorization": os.environ["U3_POOL"]})
    pool_http = urllib3.HTTPConnectionPool("https://explicit.example.com")
    pool_http.request("GET", "/v1/exp", headers={"Authorization": os.environ["U3_EXP"]})
    pool_dyn = urllib3.HTTPSConnectionPool(dyn_host)
    pool_dyn.request("GET", "/v1/dyn", headers={"Authorization": os.environ["U3_DYN"]})

def with_httpclient():
    conn = http.client.HTTPSConnection("hc.example.com")
    conn.request("PUT", "/v1/hc", headers={"Authorization": os.environ["HC_KEY"]})

def with_prepared():
    s = requests.Session()
    s.headers.update(Authorization=os.environ["PREP_SESS"])
    req = requests.Request("PUT", "https://prep.example.com/v1/item", headers={"X-API-Key": os.environ["PREP_REQ"]})
    prepped = req.prepare()
    s.send(prepped)
    req_star = requests.Request(dyn_m, "https://prep.example.com/v1/star", headers={"X-API-Key": os.environ["PREP_REQ"]})
    s.send(req_star.prepare())
    s.send(unknown_req)
""",
        },
    )
    document = scan(root)
    pairs = sent(document)
    assert ("env:.:AIO_KEY", "endpoint:PUT:aio.example.com/v1/sync") in pairs
    assert ("env:.:URL_KEY", "endpoint:PUT:url.example.com/v1/put") in pairs
    assert ("env:.:URL_VAULT", "endpoint:PUT:url.example.com/v1/put") in pairs
    assert ("env:.:URL_POST_KEY", "endpoint:POST:url.example.com/v1/post") in pairs
    assert ("env:.:URL_GET_KEY", "endpoint:GET:url.example.com/v1/get") in pairs
    assert ("env:.:URL_Q", "endpoint:GET:urlq.example.com/v1") in pairs
    assert ("env:.:U3_DIRECT", "endpoint:PUT:u3.example.com/v1/direct") in pairs
    assert ("env:.:U3_PM", "endpoint:POST:u3.example.com/v1/pm") in pairs
    assert ("env:.:U3_POOL", "endpoint:PUT:pool.example.com/v1/pool") in pairs
    assert ("env:.:U3_EXP", "endpoint:GET:explicit.example.com/v1/exp") in pairs
    assert ("env:.:HC_KEY", "endpoint:PUT:hc.example.com/v1/hc") in pairs
    assert ("env:.:PREP_SESS", "endpoint:PUT:prep.example.com/v1/item") in pairs
    assert ("env:.:PREP_REQ", "endpoint:PUT:prep.example.com/v1/item") in pairs
    assert ("env:.:PREP_REQ", "endpoint:*:prep.example.com/v1/star") in pairs


def test_shared_expanded_key_headers_across_js_shell_and_cpp(tmp_path: Path):
    root = write_tree(
        tmp_path,
        {
            "app.ts": """\
fetch("https://vault.example.com/v1/secret", {
  method: "PUT",
  headers: { "X-Vault-Token": process.env.JS_VAULT, "Idempotency-Key": process.env.JS_IDEMP },
});
""",
            "run.sh": 'curl -X PUT -H "DD-API-KEY: $SH_DD" -H "Idempotency-Key: $SH_IDEMP" https://api.datadoghq.com/api/v1/series\n',
            "client.cpp": """\
#include <curl/curl.h>
#include <cstdlib>
#include <string>
void send() {
    CURL *c = curl_easy_init();
    struct curl_slist *h = nullptr;
    std::string tok = std::string("X-Custom-Token: ") + std::getenv("CPP_TOK");
    h = curl_slist_append(h, tok.c_str());
    curl_easy_setopt(c, CURLOPT_URL, "https://cpp.example.com/v1/push");
}
""",
        },
    )
    document = scan(root)
    pairs = sent(document)
    assert ("env:.:JS_VAULT", "endpoint:PUT:vault.example.com/v1/secret") in pairs
    assert ("env:.:SH_DD", "endpoint:PUT:api.datadoghq.com/api/v1/series") in pairs
    assert ("env:.:CPP_TOK", "endpoint:GET:cpp.example.com/v1/push") in pairs
    assert not any(src in ("env:.:JS_IDEMP", "env:.:SH_IDEMP") for src, _ in pairs)


def test_python_opaque_headers_and_auth_and_non_auth_headers(tmp_path: Path):
    root = write_tree(
        tmp_path,
        {
            "app.py": """\
import os
import requests
import httpx
import aiohttp
import urllib.request
import urllib3
import http.client

async def run(external_auth, custom_auth_instance, payload, dyn_url):
    requests.put("https://api.example.com/v1/items", headers=external_auth.get_headers(), json=payload)
    requests.put("https://api.example.com/v1/items", auth=custom_auth_instance)
    requests.put(dyn_url, auth=custom_auth_instance)
    httpx.post("https://hx.example.com/v1", headers=external_auth.get_headers())
    httpx.post("https://hx.example.com/v1", auth=custom_auth_instance)
    async with aiohttp.ClientSession() as s:
        await s.get("https://aio.example.com/v1", headers=external_auth.get_headers())
        await s.get("https://aio.example.com/v1", auth=custom_auth_instance)
    urllib.request.urlopen(urllib.request.Request("https://ur.example.com/v1", headers=external_auth.get_headers()))
    urllib3.request("GET", "https://u3.example.com/v1", headers=external_auth.get_headers())
    conn = http.client.HTTPSConnection("hc.example.com")
    conn.request("GET", "/v1", headers=external_auth.get_headers())
    # Non-auth resolved headers and headerless calls must NOT be flagged:
    requests.get("https://ok.example.com/v1", headers={"Accept": "application/json"})
    requests.get("https://ok.example.com/v2", headers={})
    requests.get("https://ok.example.com/v3", headers=None, auth=None)
    requests.get("https://ok.example.com/v4")
    # Opaque headers on a non-external/dynamic URL without auth= should NOT be flagged as opaque headers:
    requests.get(dyn_url, headers=external_auth.get_headers())
    requests.get("http://localhost:8000/v1", headers=external_auth.get_headers())
""",
        },
    )
    document = scan(root)
    assert sent(document) == []
    unresolved = [(u["line"], u["reason"], u["text"]) for u in document["unresolved"]]
    assert unresolved == [
        (10, "an HTTP call passes headers that cannot be read statically", "requests.put(headers)"),
        (11, "an HTTP call passes auth that cannot be read statically", "requests.put(auth)"),
        (12, "an HTTP call passes auth that cannot be read statically", "requests.put(auth)"),
        (13, "an HTTP call passes headers that cannot be read statically", "httpx.post(headers)"),
        (14, "an HTTP call passes auth that cannot be read statically", "httpx.post(auth)"),
        (
            16,
            "an HTTP call passes headers that cannot be read statically",
            "aiohttp.ClientSession().get(headers)",
        ),
        (
            17,
            "an HTTP call passes auth that cannot be read statically",
            "aiohttp.ClientSession().get(auth)",
        ),
        (
            18,
            "an HTTP call passes headers that cannot be read statically",
            "urllib.request.urlopen(headers)",
        ),
        (
            19,
            "an HTTP call passes headers that cannot be read statically",
            "urllib3.request(headers)",
        ),
        (
            21,
            "an HTTP call passes headers that cannot be read statically",
            "http.client.HTTPSConnection().request(headers)",
        ),
    ]


def test_python_local_imports_and_langchain_openai_pinecone_env_vars(tmp_path: Path):
    root = write_tree(
        tmp_path,
        {
            "app.py": """\
import os

def call_openai_local():
    from openai import OpenAI
    client = OpenAI(api_key=os.environ["LOCAL_OPENAI_KEY"])
    return client.chat.completions.create(model="gpt-4o", messages=[])

def call_openai_default():
    from openai import OpenAI
    client = OpenAI()
    return client.embeddings.create(model="text-embedding-3-small", input="hi")

def call_langchain_local():
    from langchain_openai import ChatOpenAI
    from langchain_anthropic import ChatAnthropic
    from langchain_pinecone import PineconeVectorStore
    llm = ChatOpenAI()
    claude = ChatAnthropic(api_key=os.getenv("LC_ANTHROPIC_KEY"))
    vs = PineconeVectorStore()
    return llm, claude, vs
""",
        },
    )
    document = scan(root)
    pairs = sent(document)
    assert ("env:.:LOCAL_OPENAI_KEY", "operation:openai:chat.completions.create") in pairs
    assert ("env:.:OPENAI_API_KEY", "operation:openai:embeddings.create") in pairs
    assert ("env:.:OPENAI_API_KEY", "provider:openai") in pairs
    assert ("env:.:LC_ANTHROPIC_KEY", "provider:anthropic") in pairs
    assert ("env:.:PINECONE_API_KEY", "provider:pinecone") in pairs


def test_python_security_and_crossfile_header_helpers(tmp_path: Path):
    root = write_tree(
        tmp_path,
        {
            "auth.py": """\
import os

def get_headers():
    return {"Authorization": f"Bearer {os.environ['CROSS_FILE_KEY']}"}

def literal_only_headers():
    return {"Authorization": "Bearer hardcoded"}

def not_a_helper():
    return 123

STATIC_HEADERS = {
    "Accept": "application/json",
    "X-Token": "hardcoded",
    "X-API-Key": os.environ["CROSS_DICT_KEY"],
}
""",
            "pkg/__init__.py": """\
import os

def pkg_headers():
    return {"Authorization": f"Bearer {os.environ['PKG_FILE_KEY']}"}
""",
            "app.py": """\
import os
from os import getenv
import requests
from fastapi import FastAPI
import auth
from auth import get_headers, not_a_helper, STATIC_HEADERS
from pkg import pkg_headers
from external_pkg import ext_headers

app = FastAPI()
BOT_TOKEN = "/bot123456:PLANTED-BOT-SECRET"
BASE64_KEY = "/9j/4AAQSkZJRg"
HARDCODED_TOKEN = "PLANTED-VAR-SECRET"

@app.get("/cross")
def cross_route():
    requests.put("https://api.example.com/v1/route", headers=get_headers())
    requests.put("https://api.example.com/v1/pkg", headers=pkg_headers())

def send(opaque_param, external_auth):
    # Cross-file header helpers resolve cleanly without Unresolved:
    requests.put("https://api.example.com/v1/a", headers=get_headers())
    requests.put("https://api.example.com/v1/b", headers=auth.get_headers())
    requests.put("https://api.example.com/v1/c", headers=STATIC_HEADERS)
    # Unresolved imported helpers (missing module, non-helper symbol, stdlib):
    requests.put("https://api.example.com/v1/ext", headers=ext_headers())
    requests.put("https://api.example.com/v1/nh", headers=not_a_helper())
    requests.put("https://api.example.com/v1/std1", headers=getenv())
    requests.put("https://api.example.com/v1/std2", headers=os.getenv())
    # Path/query secret constants must NEVER leak into endpoint IDs:
    requests.post(f"https://api.telegram.org/{BOT_TOKEN}/sendMessage", headers={"Authorization": os.environ["TG_KEY"]})
    requests.post(f"https://api.telegram.org{BOT_TOKEN}/sendMessage", headers={"Authorization": os.environ["TG_KEY"]})
    requests.get(f"https://q.example.com/v1?api_key={BASE64_KEY}")
    # Hardcoded secret in variable/f-string/concat emits value-in-code:
    requests.put("https://lit.example.com/v1", headers={"Authorization": f"Bearer {HARDCODED_TOKEN}"})
    requests.put("https://lit.example.com/v2", headers={"Authorization": "Bearer " + HARDCODED_TOKEN})
    # Opaque param mutated locally and dict updated with opaque arg MUST remain Unresolved:
    opaque_param["Accept"] = "application/json"
    requests.put("https://op.example.com/v1", headers=opaque_param)
    d = {}
    d.update(external_auth.get_headers())
    requests.put("https://op.example.com/v2", headers=d)
    # Flow-ordered dict mutation: call BEFORE mutation is not tainted by later key:
    h = {"Accept": "application/json"}
    requests.get("https://order.example.com/public", headers=h)
    h["Authorization"] = os.environ["LATE_KEY"]
    requests.get("https://order.example.com/private", headers=h)
""",
        },
    )
    document = scan(root)
    pairs = sent(document)
    assert ("env:.:CROSS_FILE_KEY", "endpoint:PUT:api.example.com/v1/a") in pairs
    assert ("env:.:CROSS_FILE_KEY", "endpoint:PUT:api.example.com/v1/b") in pairs
    assert ("env:.:CROSS_FILE_KEY", "endpoint:PUT:api.example.com/v1/route") in pairs
    assert ("env:.:PKG_FILE_KEY", "endpoint:PUT:api.example.com/v1/pkg") in pairs
    assert ("env:.:CROSS_DICT_KEY", "endpoint:PUT:api.example.com/v1/c") in pairs
    assert ("env:.:TG_KEY", "endpoint:POST:api.telegram.org/{}/sendMessage") in pairs
    assert "PLANTED" not in str(document)
    assert ("env:.:LATE_KEY", "endpoint:GET:order.example.com/private") in pairs
    assert ("env:.:LATE_KEY", "endpoint:GET:order.example.com/public") not in pairs
    vic_dsts = {e["dst"] for e in edges(document, "value-in-code")}
    assert "endpoint:PUT:lit.example.com/v1" in vic_dsts
    assert "endpoint:PUT:lit.example.com/v2" in vic_dsts
    assert "endpoint:GET:q.example.com/v1" in vic_dsts
    unresolved_lines = {u["line"] for u in document["unresolved"]}
    assert {26, 27, 28, 29, 39, 42}.issubset(unresolved_lines)
    assert not ({17, 18, 22, 23, 24} & unresolved_lines)


def test_httpx_async_client_initialized_in_classmethod_or_aenter_flows_to_outbound_calls(
    tmp_path: Path,
):
    root = write_tree(
        tmp_path,
        {
            "gh_client.py": """\
import os
from typing import Optional
import httpx


class GitHubClient:
    def __init__(self, token: Optional[str] = None):
        self.token = token
        self._http_client: Optional[httpx.AsyncClient] = None

    @classmethod
    async def initialize(cls, token: Optional[str] = None) -> "GitHubClient":
        github_token = token or os.getenv("A_GH_TOKEN")
        if not github_token:
            raise ValueError("GitHub token required")
        client = cls(github_token)
        client._http_client = httpx.AsyncClient(
            timeout=30.0,
            headers={
                "Authorization": f"token {github_token}",
                "Accept": "application/vnd.github.v3+json",
            },
        )
        await client._http_client.get("https://api.github.com/user")
        return client

    async def get_repo(self):
        return await self._http_client.get("https://api.github.com/repos/org/repo")


class LazyAsyncClient:
    def __init__(self):
        self._client: Optional[httpx.AsyncClient] = None

    async def __aenter__(self):
        self._client = httpx.AsyncClient(
            base_url="https://api.github.com",
            headers={"Authorization": f"Bearer {os.getenv('LAZY_GH_TOKEN')}"},
        )
        return self

    async def fetch_user(self):
        return await self._client.get("/user")
""",
        },
    )
    document = scan(root)
    pairs = sent(document)
    assert ("env:.:A_GH_TOKEN", "endpoint:GET:api.github.com/user") in pairs
    assert ("env:.:A_GH_TOKEN", "endpoint:GET:api.github.com/repos/org/repo") in pairs
    assert ("env:.:LAZY_GH_TOKEN", "endpoint:GET:api.github.com/user") in pairs
    assert document["unresolved"] == []


def test_python_header_built_from_two_reads_records_both(tmp_path: Path):
    root = write_tree(
        tmp_path,
        {
            "app.py": """\
import base64
import os
import requests

URL = "https://api.example.com/v1/x"

def basic():
    tok = base64.b64encode(f"{os.environ['CLIENT_ID']}:{os.environ['CLIENT_SECRET']}".encode())
    requests.get(URL, headers={"Authorization": b"Basic " + tok})

def plus():
    tok = os.environ["TENANT"] + ":" + os.environ["TENANT_SECRET"]
    requests.get(URL, headers={"Authorization": "Basic " + tok})

def fmt():
    tok = "{}:{}".format(os.environ["F_ID"], os.environ["F_SECRET"])
    requests.get(URL, headers={"Authorization": "Basic " + tok})
""",
        },
    )
    pairs = sent(scan(root))
    dst = "endpoint:GET:api.example.com/v1/x"
    for name in ("CLIENT_ID", "CLIENT_SECRET", "TENANT", "TENANT_SECRET", "F_ID", "F_SECRET"):
        assert (f"env:.:{name}", dst) in pairs


def test_a_credential_written_into_a_url_path_never_reaches_an_endpoint_id(tmp_path: Path):
    # Planted, fake values shaped as each kind of key: none of them may appear anywhere in the graph.
    root = write_tree(
        tmp_path,
        {
            "app.py": """\
import os
import requests

HOOK = "/services/T0PLANTED0/B0PLANTED0/PLANTEDslackhooksecretxx"

requests.get("https://api.example.com/v1/tokens/ghp_PLANTEDPLANTEDPLANTEDPLANTED0001", headers={"X-Api-Key": os.environ["GH_KEY"]})
requests.post("https://api.telegram.org/bot123456789:AAPLANTEDPLANTEDPLANTEDPLANTED0000/sendMessage", headers={"X-Api-Key": os.environ["TG_KEY"]})
requests.post("https://hooks.slack.com" + HOOK, headers={"X-Api-Key": os.environ["SLACK_KEY"]})
requests.get("https://api.example.com/hooks/PLANTEDa1B2c3D4e5F6g7H8/run", headers={"X-Api-Key": os.environ["RAND_KEY"]})
requests.get("https://api.example.com/keys/PLANTEDa1B2%633D4e5F6g7H8/run", headers={"X-Api-Key": os.environ["PCT_KEY"]})
requests.get("https://api.example.com/sig/0123456789abcdef0123456789abcdef", headers={"X-Api-Key": os.environ["HEX_KEY"]})
requests.get("https://user:PLANTEDpass0rd@api.example.com/v1/me", headers={"X-Api-Key": os.environ["USER_KEY"]})
""",
        },
    )
    document = scan(root)
    pairs = sent(document)
    assert ("env:.:GH_KEY", "endpoint:GET:api.example.com/v1/tokens/{}") in pairs
    assert ("env:.:TG_KEY", "endpoint:POST:api.telegram.org/{}/sendMessage") in pairs
    assert (
        "env:.:SLACK_KEY",
        "endpoint:POST:hooks.slack.com/services/T0PLANTED0/B0PLANTED0/{}",
    ) in pairs
    assert ("env:.:RAND_KEY", "endpoint:GET:api.example.com/hooks/{}/run") in pairs
    assert ("env:.:PCT_KEY", "endpoint:GET:api.example.com/keys/{}/run") in pairs
    assert ("env:.:HEX_KEY", "endpoint:GET:api.example.com/sig/{}") in pairs
    assert ("env:.:USER_KEY", "endpoint:GET:api.example.com/v1/me") in pairs
    for planted in (
        "ghp_PLANTED",
        "AAPLANTED",
        "PLANTEDslack",
        "PLANTEDa1B2",
        "LANTEDa1B2",
        "0123456789abcdef0123",
        "PLANTEDpass",
    ):
        assert planted not in str(document)


@pytest.mark.parametrize(
    "path",
    [
        "/v1/users/{id}",
        "/v1/users/{}",
        "/openai/deployments/gpt-4o-mini-2024-07-18/chat/completions",
        "/v1/projects/550e8400-e29b-41d4-a716-446655440000/items",
        "/api/listAllOrganizationMembers/page",
        "/v2/accounts/12345678901234567890123/balance",
        "/bot/sendMessage",
        "/services/data/v58.0/sobjects/Account",
    ],
)
def test_an_ordinary_path_is_placed_as_written(path: str):
    assert python._place(f"https://api.example.com{path}", None) == ("api.example.com", path)
