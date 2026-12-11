"""Keys sent in a request's body, as an OAuth token request sends them."""

from __future__ import annotations

from pathlib import Path

import pytest
from conftest import edges, write_tree

from keylineage.audit import audit
from keylineage.readers.python import KEY_PARAMS
from keylineage.scan import scan, to_json

TOKEN_URL = "https://auth.example.com/oauth/token"
TOKEN_ENDPOINT = "endpoint:POST:auth.example.com/oauth/token"


def scanned(tmp_path: Path, code: str, name: str) -> dict:
    return scan(write_tree(tmp_path, {name: code}))


def sent(document: dict) -> list[tuple[str, str, str]]:
    return sorted(
        (e["src"].removeprefix("env:.:"), e["dst"], e["attrs"]["through"])
        for e in edges(document, "sent-to")
    )


def test_the_names_of_an_oauth_token_request_are_key_names():
    assert {"client_secret", "refresh_token", "client_assertion"} <= KEY_PARAMS
    assert (
        "client_id" not in KEY_PARAMS
        and "grant_type" not in KEY_PARAMS
        and "scope" not in KEY_PARAMS
    )


@pytest.mark.parametrize(
    ("call", "through"),
    [
        (
            'requests.post(URL, data={"grant_type": "client_credentials", "client_id": ID, "client_secret": os.environ["OAUTH_SECRET"], "scope": "openid"})',
            "requests.post(data[client_secret]",
        ),
        (
            'httpx.post(URL, json={"client_secret": os.environ["OAUTH_SECRET"]})',
            "httpx.post(json[client_secret]",
        ),
        (
            'requests.post(URL, params={"client_secret": os.environ["OAUTH_SECRET"]})',
            "requests.post(params[client_secret]",
        ),
        (
            'requests.request("POST", URL, data={"refresh_token": os.environ["OAUTH_SECRET"]})',
            "requests.request(data[refresh_token]",
        ),
    ],
)
def test_python_reads_a_key_in_a_form_or_json_body(tmp_path, call, through):
    # The Python reader takes a URL written in place.
    code = f'import os\nimport httpx\nimport requests\nID = "not-a-secret"\n{call.replace("URL", repr(TOKEN_URL))}\n'
    document = scanned(tmp_path, code, "app.py")

    assert sent(document) == [("OAUTH_SECRET", TOKEN_ENDPOINT, through)]
    assert document["unresolved"] == []


@pytest.mark.parametrize(
    ("call", "through"),
    [
        (
            'fetch(URL, { method: "POST", body: new URLSearchParams({ grant_type: "client_credentials", client_id: ID, client_secret: process.env.OAUTH_SECRET }) })',
            "fetch(body[client_secret]",
        ),
        (
            'fetch(URL, { method: "POST", body: JSON.stringify({ client_secret: process.env.OAUTH_SECRET }) })',
            "fetch(body[client_secret]",
        ),
        (
            'fetch(URL, { method: "POST", body: { refresh_token: process.env.OAUTH_SECRET } })',
            "fetch(body[refresh_token]",
        ),
        (
            "axios.post(URL, { client_secret: process.env.OAUTH_SECRET }, { timeout: 5 })",
            "axios.post(data[client_secret]",
        ),
        (
            "axios.post(URL, new URLSearchParams({ client_secret: process.env.OAUTH_SECRET }))",
            "axios.post(data[client_secret]",
        ),
        (
            'axios({ method: "post", url: URL, data: { client_secret: process.env.OAUTH_SECRET } })',
            "axios(data[client_secret]",
        ),
        (
            "got.post(URL, { form: { client_secret: process.env.OAUTH_SECRET } })",
            "got.post(form[client_secret]",
        ),
        (
            "got.post(URL, { json: { client_assertion: process.env.OAUTH_SECRET } })",
            "got.post(json[client_assertion]",
        ),
        (
            "ky.post(URL, { json: { client_secret: process.env.OAUTH_SECRET } })",
            "ky.post(json[client_secret]",
        ),
    ],
)
def test_javascript_reads_a_key_in_a_body_however_each_library_takes_one(tmp_path, call, through):
    code = f'import axios from "axios";\nimport got from "got";\nimport ky from "ky";\nconst URL = "{TOKEN_URL}";\nconst ID = "not-a-secret";\n{call};\n'
    document = scanned(tmp_path, code, "app.mjs")

    assert sent(document) == [("OAUTH_SECRET", TOKEN_ENDPOINT, through)]
    assert document["unresolved"] == []


@pytest.mark.parametrize(
    "call",
    [
        'fetch(URL, { method: "POST", body: JSON.stringify(payload) })',
        'fetch(URL, { method: "POST", body: JSON.parse(text) })',
        'fetch(URL, { method: "POST", body: { client_id: process.env.OAUTH_SECRET } })',
        "axios.get(URL, { client_secret: process.env.OAUTH_SECRET })",
        "ky.post(URL, { form: { client_secret: process.env.OAUTH_SECRET } })",
    ],
)
def test_a_body_that_is_not_written_out_or_holds_no_key_name_sends_nothing(tmp_path, call):
    code = (
        f'import axios from "axios";\nimport ky from "ky";\nconst URL = "{TOKEN_URL}";\n{call};\n'
    )
    document = scanned(tmp_path, code, "app.mjs")
    assert sent(document) == []


def test_a_literal_secret_in_a_body_is_recorded_by_place_only(tmp_path):
    document = scanned(
        tmp_path,
        f'import requests\nrequests.post("{TOKEN_URL}", data={{"client_secret": "PLANTED-LITERAL"}})\n',
        "app.py",
    )
    assert [(e["dst"], e["evidence"][0]["text"]) for e in edges(document, "value-in-code")] == [
        (TOKEN_ENDPOINT, "requests.post(data[client_secret]=<a literal>)")
    ]
    assert "PLANTED" not in to_json(document)


# --- Retired credential kinds ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("code", "name"),
    [
        (
            'import os\nimport requests\nrequests.post("https://ims-na1.adobelogin.com/ims/exchange/jwt", data={"client_secret": os.environ["OLD_SECRET"]})\n',
            "app.py",
        ),
        (
            'fetch("https://ims-na1.adobelogin.com/ims/exchange/jwt/", { method: "POST", body: new URLSearchParams({ client_secret: process.env.OLD_SECRET }) });\n',
            "app.js",
        ),
    ],
)
def test_a_key_sent_to_adobes_retired_jwt_exchange_is_a_broken_reference(tmp_path, code, name):
    document = scanned(tmp_path, code, name)

    (gap,) = [g for g in document["gaps"] if g["kind"] == "retired-credential"]
    assert gap["node"] == "env:.:OLD_SECRET"
    assert gap["detail"].startswith("sent to POST ims-na1.adobelogin.com/ims/exchange/jwt")
    assert "Adobe retired Service Account (JWT) credentials on 2025-06-30" in gap["detail"]
    text = audit(document)
    assert (
        "Broken references (1)" in text
        and "Sent to an endpoint of a credential kind its provider has retired (1)" in text
    )


def test_the_token_endpoint_of_the_kind_that_replaced_it_is_not_retired(tmp_path):
    document = scanned(
        tmp_path,
        'import os\nimport requests\nrequests.post("https://ims-na1.adobelogin.com/ims/token/v3", data={"client_secret": os.environ["NEW_SECRET"]})\nrequests.post("https://other.example.com/ims/exchange/jwt", data={"client_secret": os.environ["ELSEWHERE"]})\n',
        "app.py",
    )
    assert [g for g in document["gaps"] if g["kind"] == "retired-credential"] == []


# --- OAuth `code` & minted-token outbound flow ----------------------------------------------------


def test_oauth_body_code_is_tracked_only_when_oauth_fields_are_present(tmp_path):
    oauth_doc = scanned(
        tmp_path / "oauth",
        """
import os
import requests
requests.post(
    "https://auth.example.com/oauth/token",
    data={
        "grant_type": os.getenv("A_GRANT_TYPE"),
        "client_id": os.getenv("A_CLIENT_ID"),
        "client_secret": os.getenv("A_CLIENT_SECRET"),
        "code": os.getenv("A_AUTH_CODE"),
    },
)
""",
        "app.py",
    )
    assert sent(oauth_doc) == [
        ("A_AUTH_CODE", TOKEN_ENDPOINT, "requests.post(data[code]"),
        ("A_CLIENT_SECRET", TOKEN_ENDPOINT, "requests.post(data[client_secret]"),
    ]

    plain_doc = scanned(
        tmp_path / "plain",
        'import os\nimport requests\nrequests.post("https://api.example.com/events", json={"code": os.getenv("STATUS_CODE")})\n',
        "app.py",
    )
    assert sent(plain_doc) == []


def test_minted_oauth_token_flows_through_cache_refresh_retry_to_outbound_github(tmp_path):
    code = """
import os
import requests
from github import Auth, Github

_CACHED_TOKEN = None


class TokenError(Exception):
    pass


def get_service_token() -> str:
    global _CACHED_TOKEN
    try:
        response = requests.post(
            url=os.getenv("A_TOKEN_ENDPOINT"),
            data={
                "grant_type": os.getenv("A_GRANT_TYPE"),
                "client_id": os.getenv("A_CLIENT_ID"),
                "client_secret": os.getenv("A_CLIENT_SECRET"),
                "code": os.getenv("A_AUTH_CODE"),
            },
            timeout=30,
        ).json()
        token = response["access_token"]
    except Exception as e:
        raise TokenError("Cannot retrieve service token") from e
    _CACHED_TOKEN = token
    return token


def _refresh_service_token() -> str:
    return get_service_token()


def _passthrough_request():
    token = _CACHED_TOKEN or get_service_token()
    resp = requests.get(
        "https://api.github.com/repos/org/repo",
        headers={"Authorization": f"Bearer {token}"},
    )
    if resp.status_code == 401:
        token = _refresh_service_token()
        resp = requests.get(
            "https://api.github.com/repos/org/repo",
            headers={"Authorization": f"Bearer {token}"},
        )
    return resp


def make_gh_client():
    token = get_service_token()
    return Github(auth=Auth.Token(token))
"""
    document = scanned(tmp_path, code, "charts.py")
    assert sent(document) == [
        (
            "A_AUTH_CODE",
            "endpoint:GET:api.github.com/repos/org/repo",
            "requests.get(headers[Authorization]",
        ),
        (
            "A_AUTH_CODE",
            "operation:http:POST($A_TOKEN_ENDPOINT)",
            "requests.post(data[code]",
        ),
        ("A_AUTH_CODE", "provider:github", "Github(auth"),
        (
            "A_CLIENT_SECRET",
            "endpoint:GET:api.github.com/repos/org/repo",
            "requests.get(headers[Authorization]",
        ),
        (
            "A_CLIENT_SECRET",
            "operation:http:POST($A_TOKEN_ENDPOINT)",
            "requests.post(data[client_secret]",
        ),
        ("A_CLIENT_SECRET", "provider:github", "Github(auth"),
    ]
    assert all(
        "computed or comes from further away" not in u["reason"] for u in document["unresolved"]
    )


def test_minted_token_variants_and_multi_return_cache_helper(tmp_path):
    code = """
import json
import os
import requests

_TOKEN_CACHE = None


def get_token() -> str:
    global _TOKEN_CACHE
    if _TOKEN_CACHE:
        return _TOKEN_CACHE
    resp = requests.post(
        "https://auth.example.com/oauth/token",
        data={"client_secret": os.environ["SVC_SECRET"]},
    )
    token = json.loads(resp.text).get("access_token")
    _TOKEN_CACHE = token
    return token


def call_api():
    requests.get(
        "https://api.github.com/user",
        headers={"Authorization": f"Bearer {get_token()}"},
    )
    requests.get(
        "https://api.github.com/orgs",
        headers={"Authorization": f"Bearer {_TOKEN_CACHE}"},
    )
"""
    document = scanned(tmp_path, code, "app.py")
    assert sent(document) == [
        ("SVC_SECRET", "endpoint:GET:api.github.com/orgs", "requests.get(headers[Authorization]"),
        ("SVC_SECRET", "endpoint:GET:api.github.com/user", "requests.get(headers[Authorization]"),
        ("SVC_SECRET", TOKEN_ENDPOINT, "requests.post(data[client_secret]"),
    ]
    assert document["unresolved"] == []


def test_minted_token_flows_cross_file_to_outbound_calls(tmp_path):
    root = write_tree(
        tmp_path,
        {
            "auth.py": """
import os
import requests

_CACHED_TOKEN = None


def get_service_token() -> str:
    global _CACHED_TOKEN
    response = requests.post(
        "https://auth.example.com/oauth/token",
        data={
            "grant_type": "authorization_code",
            "client_secret": os.getenv("A_CLIENT_SECRET"),
            "code": os.getenv("A_AUTH_CODE"),
        },
    ).json()
    token = response["access_token"]
    _CACHED_TOKEN = token
    return token
""",
            "client.py": """
import requests
from github import Auth, Github
from auth import get_service_token


def call_github():
    token = get_service_token()
    requests.get("https://api.github.com/user", headers={"Authorization": f"Bearer {token}"})
    return Github(auth=Auth.Token(token))
""",
        },
    )
    document = scan(root)
    assert sent(document) == [
        (
            "A_AUTH_CODE",
            "endpoint:GET:api.github.com/user",
            "requests.get(headers[Authorization]",
        ),
        ("A_AUTH_CODE", TOKEN_ENDPOINT, "requests.post(data[code]"),
        ("A_AUTH_CODE", "provider:github", "Github(auth"),
        (
            "A_CLIENT_SECRET",
            "endpoint:GET:api.github.com/user",
            "requests.get(headers[Authorization]",
        ),
        ("A_CLIENT_SECRET", TOKEN_ENDPOINT, "requests.post(data[client_secret]"),
        ("A_CLIENT_SECRET", "provider:github", "Github(auth"),
    ]
    assert document["unresolved"] == []


def test_non_token_json_field_and_ambiguous_helper_do_not_guess(tmp_path):
    code = """
import os
import requests


def get_non_token():
    resp = requests.post(
        "https://auth.example.com/oauth/token",
        data={"client_secret": os.environ["SVC_SECRET"]},
    ).json()
    return resp["display_name"]


def ambiguous(flag: bool):
    if flag:
        return os.environ["KEY_A"]
    return os.environ["KEY_B"]


requests.get("https://api.github.com/a", headers={"Authorization": f"Bearer {get_non_token()}"})
requests.get("https://api.github.com/b", headers={"Authorization": f"Bearer {ambiguous(True)}"})
"""
    document = scanned(tmp_path, code, "app.py")
    assert sent(document) == [("SVC_SECRET", TOKEN_ENDPOINT, "requests.post(data[client_secret]")]
    assert len(document["unresolved"]) == 2


def test_nested_token_envelopes_async_session_minting_and_no_literal_leak(tmp_path):
    root = write_tree(
        tmp_path,
        {
            "auth.py": """
import os
import httpx


async def mint_nested() -> str:
    async with httpx.AsyncClient() as client:
        resp = await client.post(
            "https://auth.example.com/oauth/token",
            data={"client_secret": os.getenv("A_CLIENT_SECRET")},
        )
        return resp.json().get("data", {}).get("access_token")


def get_token(override: str | None = None) -> str:
    return override or os.getenv("A_FALLBACK_TOKEN")


def auth_headers() -> dict[str, str]:
    return {"Authorization": f"Bearer {mint_nested()}"}


def literal_mint() -> str:
    resp = httpx.post(
        "https://auth.example.com/oauth/token",
        data={"grant_type": "authorization_code", "code": "PLANTED-OAUTH-CODE"},
    ).json()
    return resp["data"]["access_token"]
""",
            "caller.py": """
import requests
from auth import auth_headers, get_token, literal_mint


def run():
    requests.get("https://api.github.com/nested", headers=auth_headers())
    requests.get("https://api.github.com/fallback", headers={"Authorization": f"Bearer {get_token()}"})
    requests.get("https://api.github.com/lit", headers={"Authorization": f"Bearer {literal_mint()}"})
""",
        },
    )
    document = scan(root)
    assert "PLANTED" not in to_json(document)
    pairs = {(src, dst) for src, dst, _ in sent(document)}
    assert ("A_CLIENT_SECRET", "endpoint:GET:api.github.com/nested") in pairs
    assert ("A_FALLBACK_TOKEN", "endpoint:GET:api.github.com/fallback") in pairs
    assert any(
        e["dst"] == TOKEN_ENDPOINT
        and e["evidence"][0]["text"] == "httpx.post(data[code]=<a literal>)"
        for e in edges(document, "value-in-code")
    )


def test_token_exchange_and_tracing_edge_branches(tmp_path):
    code = """
import json
import os
import urllib.request
import requests
import some_third_party_sdk

_OPAQUE_GLOBAL = None
_CYCLIC_GLOBAL = None


def _mutate_opaque():
    global _OPAQUE_GLOBAL
    _OPAQUE_GLOBAL += "x"


def _write_uninitialized_global():
    global _NO_MODULE_INIT
    _NO_MODULE_INIT = os.getenv("A_UNINIT_GLOBAL")


def _write_uninitialized_global_again():
    global _NO_MODULE_INIT
    _NO_MODULE_INIT = os.getenv("A_UNINIT_GLOBAL")


def _write_cyclic_global():
    global _CYCLIC_GLOBAL
    _CYCLIC_GLOBAL = _read_cyclic_global()


def _read_cyclic_global():
    return _CYCLIC_GLOBAL


def _self_recursive():
    return _self_recursive()


def _or_unresolved(a, b):
    return a or b


def _mint_via_urlopen():
    req = urllib.request.Request(
        "https://auth.example.com/oauth/token",
        headers={"X-API-Key": os.getenv("A_URLOPEN_KEY")},
    )
    return json.loads(urllib.request.urlopen(req).read())["access_token"]


def _mint_via_urlopen_dynamic(dynamic_url):
    return json.loads(urllib.request.urlopen(dynamic_url).read())["access_token"]


def _mint_via_session_send():
    sess = requests.Session()
    req = requests.Request(
        "POST",
        "https://auth.example.com/oauth/token",
        data={"client_secret": os.getenv("A_SEND_SECRET")},
    )
    return sess.send(req).json()["access_token"]


def _mint_duplicate_reads():
    resp = requests.post(
        "https://auth.example.com/oauth/token",
        data={
            "grant_type": "authorization_code",
            "client_secret": os.getenv("A_DUP_SECRET"),
            "code": os.getenv("A_DUP_SECRET"),
        },
    ).json()
    return resp["access_token"]


class TokenService:
    def _get_token(self):
        resp = requests.post(
            "https://auth.example.com/oauth/token",
            data={"client_secret": os.getenv("A_METHOD_SECRET")},
        ).json()
        return resp["access_token"]

    def call_api(self):
        requests.get(
            "https://api.github.com/method",
            headers={"Authorization": f"Bearer {self._get_token()}"},
        )


def exercise_edges(param_dict, cond, dyn_env, p1, p2):
    # Unbound param, non-HTTP call, dict literal, and deep subscript chain in _unwrap_token_exchange:
    t_param = param_dict["access_token"]
    t_non_http = dict()["access_token"]
    t_dict_lit = {"access_token": "x"}["access_token"]
    t_deep = param_dict["a"]["b"]["c"]["d"]["e"]["f"]["g"]["h"]["i"]["access_token"]
    # None-only IfExp, failing BoolOp(Or), cycle guards (fn, var, global, header):
    t_none_if = None if cond else None
    t_or_fail = p1 or p2
    v_a = v_b
    v_b = v_a
    h_a = f"Bearer {h_b}"
    h_b = f"Bearer {h_a}"
    for tok in (
        t_param,
        t_non_http,
        t_deep,
        t_none_if,
        t_or_fail,
        _self_recursive(),
        v_a,
        _OPAQUE_GLOBAL,
        _CYCLIC_GLOBAL,
        _mint_via_urlopen_dynamic(dyn_env),
    ):
        pass
    requests.get("https://api.github.com/e1", headers={"Authorization": f"Bearer {t_param}"})
    requests.get("https://api.github.com/e2", headers={"Authorization": f"Bearer {t_non_http}"})
    requests.get("https://api.github.com/e2b", headers={"Authorization": f"Bearer {t_dict_lit}"})
    requests.get("https://api.github.com/e3", headers={"Authorization": f"Bearer {t_deep}"})
    requests.get("https://api.github.com/e4", headers={"Authorization": f"Bearer {t_none_if}"})
    requests.get("https://api.github.com/e5", headers={"Authorization": f"Bearer {t_or_fail}"})
    requests.get("https://api.github.com/e6", headers={"Authorization": f"Bearer {_self_recursive()}"})
    requests.get("https://api.github.com/e7", headers={"Authorization": f"Bearer {v_a}"})
    requests.get("https://api.github.com/e8", headers={"Authorization": h_a})
    requests.get("https://api.github.com/e9", headers={"Authorization": f"Bearer {_OPAQUE_GLOBAL}"})
    requests.get("https://api.github.com/e10", headers={"Authorization": f"Bearer {_CYCLIC_GLOBAL}"})
    requests.get("https://api.github.com/e11", headers={"Authorization": f"Bearer {_mint_via_urlopen_dynamic(dyn_env)}"})
    # Working paths:
    requests.get("https://api.github.com/u1", headers={"Authorization": f"Bearer {_mint_via_urlopen()}"})
    requests.get("https://api.github.com/u2", headers={"Authorization": f"Bearer {_mint_via_session_send()}"})
    requests.get("https://api.github.com/u3", headers={"Authorization": f"Bearer {_mint_duplicate_reads()}"})
    requests.get("https://api.github.com/u4", headers={"Authorization": f"Bearer {_NO_MODULE_INIT}"})
    # Computed env key passed to generic 3rd-party SDK (traced[1] is None):
    some_third_party_sdk.Client(api_key=os.environ[dyn_env])
"""
    document = scanned(tmp_path, code, "edges.py")
    pairs = {(src, dst) for src, dst, _ in sent(document)}
    assert ("A_URLOPEN_KEY", "endpoint:GET:api.github.com/u1") in pairs
    assert ("A_SEND_SECRET", "endpoint:GET:api.github.com/u2") in pairs
    assert ("A_DUP_SECRET", "endpoint:GET:api.github.com/u3") in pairs
    assert ("A_UNINIT_GLOBAL", "endpoint:GET:api.github.com/u4") in pairs
    assert ("A_METHOD_SECRET", "endpoint:GET:api.github.com/method") in pairs


@pytest.mark.parametrize(
    ("call", "through"),
    [
        (
            'requests.post(URL, {"client_secret": os.environ["OAUTH_SECRET"]})',
            "requests.post(data[client_secret]",
        ),
        (
            'requests.get(URL, {"client_secret": os.environ["OAUTH_SECRET"]})',
            "requests.get(params[client_secret]",
        ),
        (
            'requests.post(URL, None, {"client_secret": os.environ["OAUTH_SECRET"]})',
            "requests.post(json[client_secret]",
        ),
        (
            'requests.request("POST", URL, None, {"client_secret": os.environ["OAUTH_SECRET"]})',
            "requests.request(data[client_secret]",
        ),
    ],
)
def test_python_reads_a_key_in_a_body_written_by_position(tmp_path, call, through):
    code = f'import os\nimport requests\nURL = "{TOKEN_URL}"\n{call}\n'
    document = scanned(tmp_path, code, "app.py")
    assert [s[2] for s in sent(document)] == [through]


def test_python_reads_a_header_written_by_position(tmp_path):
    code = (
        "import os\nimport requests\n"
        f'requests.Session().request("GET", "{TOKEN_URL}", None, None, {{"Authorization": os.environ["HC_TOKEN"]}})\n'
    )
    document = scanned(tmp_path, code, "app.py")
    assert [s[2] for s in sent(document)] == ["requests.Session().request(headers[Authorization]"]
