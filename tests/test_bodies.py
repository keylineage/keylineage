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
