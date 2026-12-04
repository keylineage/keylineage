"""Keys sent in a request's body, as an OAuth token request sends them: Adobe IMS's first among them."""

from __future__ import annotations

from pathlib import Path

import pytest
from conftest import edges, write_tree

from keylineage.audit import audit
from keylineage.readers.python import KEY_PARAMS
from keylineage.scan import scan, to_json

IMS = "endpoint:POST:ims-na1.adobelogin.com/ims/token/v3"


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
            'requests.post(URL, data={"grant_type": "client_credentials", "client_id": ID, "client_secret": os.environ["ADOBE_SECRET"], "scope": "openid"})',
            "requests.post(data[client_secret]",
        ),
        (
            'httpx.post(URL, json={"client_secret": os.environ["ADOBE_SECRET"]})',
            "httpx.post(json[client_secret]",
        ),
        (
            'requests.post(URL, params={"client_secret": os.environ["ADOBE_SECRET"]})',
            "requests.post(params[client_secret]",
        ),
        (
            'requests.request("POST", URL, data={"refresh_token": os.environ["ADOBE_SECRET"]})',
            "requests.request(data[refresh_token]",
        ),
    ],
)
def test_python_reads_a_key_in_a_form_or_json_body(tmp_path, call, through):
    # The Python reader takes a URL written in place.
    code = f'import os\nimport httpx\nimport requests\nID = "not-a-secret"\n{call.replace("URL", repr("https://ims-na1.adobelogin.com/ims/token/v3"))}\n'
    document = scanned(tmp_path, code, "app.py")

    assert sent(document) == [("ADOBE_SECRET", IMS, through)]
    assert document["unresolved"] == []


@pytest.mark.parametrize(
    ("call", "through"),
    [
        (
            'fetch(URL, { method: "POST", body: new URLSearchParams({ grant_type: "client_credentials", client_id: ID, client_secret: process.env.ADOBE_SECRET }) })',
            "fetch(body[client_secret]",
        ),
        (
            'fetch(URL, { method: "POST", body: JSON.stringify({ client_secret: process.env.ADOBE_SECRET }) })',
            "fetch(body[client_secret]",
        ),
        (
            'fetch(URL, { method: "POST", body: { refresh_token: process.env.ADOBE_SECRET } })',
            "fetch(body[refresh_token]",
        ),
        (
            "axios.post(URL, { client_secret: process.env.ADOBE_SECRET }, { timeout: 5 })",
            "axios.post(data[client_secret]",
        ),
        (
            "axios.post(URL, new URLSearchParams({ client_secret: process.env.ADOBE_SECRET }))",
            "axios.post(data[client_secret]",
        ),
        (
            'axios({ method: "post", url: URL, data: { client_secret: process.env.ADOBE_SECRET } })',
            "axios(data[client_secret]",
        ),
        (
            "got.post(URL, { form: { client_secret: process.env.ADOBE_SECRET } })",
            "got.post(form[client_secret]",
        ),
        (
            "got.post(URL, { json: { client_assertion: process.env.ADOBE_SECRET } })",
            "got.post(json[client_assertion]",
        ),
        (
            "ky.post(URL, { json: { client_secret: process.env.ADOBE_SECRET } })",
            "ky.post(json[client_secret]",
        ),
    ],
)
def test_javascript_reads_a_key_in_a_body_however_each_library_takes_one(tmp_path, call, through):
    code = f'import axios from "axios";\nimport got from "got";\nimport ky from "ky";\nconst URL = "https://ims-na1.adobelogin.com/ims/token/v3";\nconst ID = "not-a-secret";\n{call};\n'
    document = scanned(tmp_path, code, "app.mjs")

    assert sent(document) == [("ADOBE_SECRET", IMS, through)]
    assert document["unresolved"] == []


@pytest.mark.parametrize(
    "call",
    [
        'fetch(URL, { method: "POST", body: JSON.stringify(payload) })',
        'fetch(URL, { method: "POST", body: JSON.parse(text) })',
        'fetch(URL, { method: "POST", body: { client_id: process.env.ADOBE_SECRET } })',
        "axios.get(URL, { client_secret: process.env.ADOBE_SECRET })",
        "ky.post(URL, { form: { client_secret: process.env.ADOBE_SECRET } })",
    ],
)
def test_a_body_that_is_not_written_out_or_holds_no_key_name_sends_nothing(tmp_path, call):
    code = f'import axios from "axios";\nimport ky from "ky";\nconst URL = "https://ims-na1.adobelogin.com/ims/token/v3";\n{call};\n'
    document = scanned(tmp_path, code, "app.mjs")
    assert sent(document) == []


def test_a_literal_secret_in_a_body_is_recorded_by_place_only(tmp_path):
    document = scanned(
        tmp_path,
        'import requests\nrequests.post("https://ims-na1.adobelogin.com/ims/token/v3", data={"client_secret": "PLANTED-LITERAL"})\n',
        "app.py",
    )
    assert [(e["dst"], e["evidence"][0]["text"]) for e in edges(document, "value-in-code")] == [
        (IMS, "requests.post(data[client_secret]=<a literal>)")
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
