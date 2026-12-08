"""Opt-in zero-custody remote value shape classification via `verify.HASHER`."""

from __future__ import annotations

import base64
import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest
from test_verify import KEY, no_history
from test_verify import tools as tools

from keylineage import audit, classify, link, model, ui, verify
from keylineage.cli import build_parser, main
from keylineage.scan import scan, to_json

OPTIONS = verify.Options()


def _node(node_id: str, kind: str, **attrs: str) -> dict:
    return {"id": node_id, "kind": kind, "attrs": attrs}


def _edge(src: str, dst: str, kind: str, **attrs: str) -> dict:
    item: dict = {"src": src, "dst": dst, "kind": kind}
    if attrs:
        item["attrs"] = attrs
    return item


def _graph(nodes: list[dict], edges: list[dict] | None = None, **extra: object) -> dict:
    doc: dict = {
        model.MARKER_KEY: "graph",
        "schema": model.SCHEMA,
        "repositories": ["."],
        "files": {},
        "nodes": nodes,
        "edges": edges or [],
        "gaps": [],
        "unresolved": [],
        "notes": [],
        "probes": [],
        "stated": {"deploys": []},
    }
    doc.update(extra)
    return doc


def _classify_raw(tools_state: Path, raw_text: str) -> classify.Classified:
    """Pipe `raw_text` through the stand-in `aws` SSM tool into the real isolated `verify.HASHER`."""
    (tools_state / "aws.out").write_text(raw_text + "\n")
    read = verify.how_to_read("aws-ssm:/app/item", OPTIONS)
    assert isinstance(read, verify.Read)
    result, why = classify.run_classify(read, KEY)
    assert why == "" and result is not None
    return result


# Dynamically assembled synthetic vendor tokens so static secret scanners do not trigger on test fixtures.
def _synthetic_credentials() -> list[tuple[str, str]]:
    pem_head = "-" * 5 + "BEGIN " + "PRIVATE " + "KEY" + "-" * 5
    pem_tail = "-" * 5 + "END " + "PRIVATE " + "KEY" + "-" * 5
    return [
        ("pinecone", "_".join(("pcsk", "4tQx9", "A1b2C3d4E5f6G7h8"))),
        ("pinecone", "_".join(("pckey", "9zKm2", "Z9y8X7w6V5u4T3s2"))),
        ("anthropic", "-".join(("sk", "ant", "api03", "AbCdEfGhIjKlMnOpQrStUvWxYz012345"))),
        ("openai", "-".join(("sk", "AbCdEfGhIjKlMnOpQrStUvWx"))),
        ("openai", "-".join(("sk", "proj", "AbCdEfGhIjKlMnOpQrStUvWx"))),
        ("openai", "-".join(("sk", "svcacct", "AbCdEfGhIjKlMnOpQrStUvWx"))),
        ("openai", "-".join(("sk", "admin", "AbCdEfGhIjKlMnOpQrStUvWx"))),
        ("github", "_".join(("ghp", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"))),
        ("github", "_".join(("gho", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"))),
        ("github", "_".join(("ghu", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"))),
        ("github", "_".join(("ghs", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"))),
        ("github", "_".join(("ghr", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"))),
        ("github", "_".join(("github", "pat", "11AAABBBCCC_0123456789abcdef"))),
        ("gitlab", "-".join(("glpat", "AbCdEfGhIjKlMnOpQrSt1234"))),
        ("aws-access-key", "".join(("AKIA", "IOSFODNN7EXAMPLE"))),
        ("aws-access-key", "".join(("ASIA", "IOSFODNN7EXAMPLE"))),
        ("aws-access-key", "".join(("ABIA", "IOSFODNN7EXAMPLE"))),
        ("aws-access-key", "".join(("ACCA", "IOSFODNN7EXAMPLE"))),
        ("aws-access-key", "".join(("A3T1", "IOSFODNN7EXAMPLE"))),
        ("stripe", "_".join(("sk", "live", "1234567890abcdef1234"))),
        ("stripe", "_".join(("sk", "test", "1234567890abcdef1234"))),
        ("stripe", "_".join(("rk", "live", "1234567890abcdef1234"))),
        ("stripe", "_".join(("rk", "test", "1234567890abcdef1234"))),
        ("stripe", "_".join(("whsec", "1234567890abcdef1234"))),
        ("slack", "-".join(("xoxb", "1234567890", "abcdefghijkl"))),
        ("slack", "-".join(("xoxp", "1234567890", "abcdefghijkl"))),
        ("slack", "-".join(("xapp", "1", "A0123456789", "abcdef123456"))),
        ("databricks", "".join(("dapi", "0123456789abcdef0123456789abcdef"))),
        ("databricks", "".join(("dapi", "0123456789abcdef0123456789abcdef", "-2"))),
        ("vault-token", ".".join(("hvs", "CAESIJexampleVaultToken123456"))),
        ("vault-token", ".".join(("hvb", "AAAAAQexampleBatchToken123456"))),
        ("vault-token", ".".join(("hvr", "AAAAAQexampleRecoveryToken123"))),
        ("google-api-key", "".join(("AIza", "SyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe"))),
        ("huggingface", "_".join(("hf", "AbCdEfGhIjKlMnOpQrStUvWxYz"))),
        ("npm", "_".join(("npm", "AbCdEfGhIjKlMnOpQrStUvWxYz123456"))),
        ("pypi", "-".join(("pypi", "AgEIcHlwaS5vcmcCJexampleToken12345"))),
        ("sendgrid", ".".join(("SG", "0123456789abcdef01", "fedcba987654321098"))),
        ("twilio", "".join(("SK", "0123456789abcdef0123456789abcdef"))),
        ("langsmith", "_".join(("lsv2", "pt", "0123456789abcdef0123456789abcdef", "0123456789"))),
        ("langsmith", "_".join(("lsv2", "sk", "0123456789abcdef0123456789abcdef", "abcdef0123"))),
        (
            "jwt",
            ".".join(("eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiJ1c2VyMTIzIn0", "SflKxwRJSMeKKF2QT4f")),
        ),
        ("private-key", f"{pem_head}\nMIIBVQIBADANBgkqhkiG9w0BAQEF\n{pem_tail}"),
        (
            "connection-uri",
            "postgres://" + "appuser" + ":" + "s3cr3tpass" + "@db.example.com:5432/prod",
        ),
        ("connection-uri", "redis://:" + "cachepass" + "@redis.internal:6379/0"),
    ]


# --- 1. Plain configuration shapes & negative cases (no entropy demotion) ------------------------


@pytest.mark.parametrize(
    ("raw_value", "expected_shape"),
    [
        ("42", "config:number"),
        ("-3.14", "config:number"),
        ("0", "config:number"),
        ("8080", "config:number"),
        ("true", "config:boolean"),
        ("FALSE", "config:boolean"),
        ("yes", "config:boolean"),
        ("No", "config:boolean"),
        ("on", "config:boolean"),
        ("off", "config:boolean"),
        ("ops@example.com", "config:email"),
        ("alerts+prod@sub.example.co.uk", "config:email"),
        ("30s", "config:duration"),
        ("500ms", "config:duration"),
        ("15m", "config:duration"),
        ("24h", "config:duration"),
        ("7d", "config:duration"),
        ("trace", "config:log-level"),
        ("debug", "config:log-level"),
        ("INFO", "config:log-level"),
        ("warn", "config:log-level"),
        ("WARNING", "config:log-level"),
        ("error", "config:log-level"),
        ("fatal", "config:log-level"),
        ("critical", "config:log-level"),
        ("us-east-1", "config:region"),
        ("eu-west-2", "config:region"),
        ("us-gov-west-1", "config:region"),
        ("us-central1", "config:region"),
        ("europe-west4", "config:region"),
        ("api.example.com", "config:domain"),
        ("db.internal", "config:domain"),
        ("cache.service.local", "config:domain"),
        ("https://api.example.com", "config:origin"),
        ("http://localhost:8080", "config:origin"),
        ("https://app.example.com/", "config:origin"),
    ],
)
def test_plain_config_shapes_are_classified(tools, raw_value, expected_shape):
    assert _classify_raw(tools, raw_value).shape == expected_shape


def test_all_config_shapes_are_covered():
    expected = {
        "number",
        "boolean",
        "email",
        "duration",
        "log-level",
        "region",
        "domain",
        "origin",
    }
    assert expected == model.CONFIG_SHAPES


@pytest.mark.parametrize(
    "opaque_value",
    [
        # Low-entropy human/database passwords MUST remain unknown (no Shannon entropy demotion).
        "hunter2",
        "password123",
        "correct-horse-battery-staple",
        "letmein",
        "P@ssw0rd!",
        "summer2026",
        # Webhooks, URLs with path/query/fragment/userinfo MUST NOT classify as origin.
        "https://"
        + "hooks.slack."
        + "com/services/"
        + "T"
        + "0" * 8
        + "/"
        + "B"
        + "0" * 8
        + "/"
        + "X" * 24,
        "https://api.example.com/v1/items?token=abc",
        "https://api.example.com/#section",
        "https://user@api.example.com",
        # Non-access-key AWS IAM IDs (user/role) must not match aws-access-key.
        "AIDA" + "IOSFODNN7EXAMPLE",
        "AROA" + "IOSFODNN7EXAMPLE",
        # Short sk- string must not over-match openai.
        "sk-short",
        # Random opaque string.
        "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6",
    ],
)
def test_passwords_webhooks_and_opaque_values_stay_unknown(tools, opaque_value):
    assert _classify_raw(tools, opaque_value).shape == "unknown"


def test_non_utf8_binary_bytes_classify_as_unknown(tools):
    (tools / "aws.out").write_bytes(b"\xff\xfe\x00\x01binary-secret")
    read = verify.how_to_read("aws-ssm:/app/raw", OPTIONS)
    assert isinstance(read, verify.Read)
    result, why = classify.run_classify(read, KEY)
    assert why == "" and result is not None and result.shape == "unknown"


# --- 2. Known vendor credential prefixes & formats -----------------------------------------------


@pytest.mark.parametrize(("vendor", "secret_value"), _synthetic_credentials())
def test_every_known_vendor_credential_format_is_classified(tools, vendor, secret_value):
    assert _classify_raw(tools, secret_value).shape == f"credential:{vendor}"


def test_every_declared_credential_shape_is_tested():
    tested = {vendor for vendor, _ in _synthetic_credentials()}
    assert tested == model.CREDENTIAL_SHAPES


# --- 3. Zero-custody guarantees & strict output allowlist ----------------------------------------


def test_zero_custody_pipe_isolation_and_env_hygiene(tools, monkeypatch):
    calls: list[tuple[list[str], dict[str, object], object]] = []
    real_popen = subprocess.Popen

    def spy_popen(argv, **kwargs):
        proc = real_popen(argv, **kwargs)
        calls.append((list(argv), dict(kwargs), proc))
        return proc

    monkeypatch.setattr(verify.subprocess, "Popen", spy_popen)
    monkeypatch.setenv("KEYLINEAGE_HMAC_KEY", "leaked-parent-key")
    monkeypatch.setenv("AWS_DEBUG", "1")
    monkeypatch.setenv("DATABRICKS_DEBUG_HEADERS", "1")
    monkeypatch.setenv("AZURE_CORE_ENABLE_HTTP_LOGGER", "true")
    monkeypatch.setenv("CLOUDSDK_CORE_LOG_HTTP", "true")
    monkeypatch.setenv("GITHUB_TOKEN", "_".join(("ghp", "should_not_pass")))
    (tools / "aws.out").write_text("8080\n")

    read = verify.how_to_read("aws-ssm:/app/port", OPTIONS)
    assert isinstance(read, verify.Read)
    result, why = classify.run_classify(read, KEY)
    assert why == "" and result is not None and result.shape == "config:number"

    (tool_argv, tool_kwargs, tool_proc), (hasher_argv, hasher_kwargs, _hasher_proc) = calls
    assert hasher_kwargs["stdin"] is tool_proc.stdout
    assert tool_proc.stdout is not None and tool_proc.stdout.closed
    assert tool_kwargs["cwd"] == "/" and hasher_kwargs["cwd"] == "/"
    assert hasher_argv[:3] == [sys.executable, "-I", "-c"]
    assert "classify" in hasher_argv
    assert all(KEY.hex() not in word for word in tool_argv + hasher_argv)

    tool_env = tool_kwargs["env"]
    hasher_env = hasher_kwargs["env"]
    assert isinstance(tool_env, dict) and isinstance(hasher_env, dict)
    assert "KEYLINEAGE_HMAC_KEY" not in tool_env
    assert hasher_env["KEYLINEAGE_HMAC_KEY"] == KEY.hex()
    seen_tool_env = json.loads((tools / "aws.env").read_text())
    assert "KEYLINEAGE_HMAC_KEY" not in seen_tool_env
    assert "AWS_DEBUG" not in seen_tool_env
    assert "DATABRICKS_DEBUG_HEADERS" not in seen_tool_env
    assert "AZURE_CORE_ENABLE_HTTP_LOGGER" not in seen_tool_env
    assert "CLOUDSDK_CORE_LOG_HTTP" not in seen_tool_env
    assert "GITHUB_TOKEN" not in seen_tool_env


def test_no_secret_value_prefix_or_substring_leaks_to_outputs_graph_audit_or_ui(
    tools, tmp_path, capsys
):
    planted_openai = "-".join(("sk", "proj", "PlantSecretToken9876543210XyZ"))
    planted_password = "MySuperSecretDbPassword7741"
    (tools / "aws.secretsmanager.out").write_text(
        json.dumps(
            json.dumps(
                {
                    "PORT": "8080",
                    "API_CRED": planted_openai,
                    "DB_PASS": planted_password,
                }
            )
        )
    )
    graph = _graph(
        nodes=[
            _node("aws-sm:app/settings", "aws-secretsmanager", secret_id="app/settings"),
            _node(
                "aws-sm:app/settings#PORT",
                "aws-secretsmanager",
                secret_id="app/settings",
                json_key="PORT",
            ),
            _node(
                "aws-sm:app/settings#API_CRED",
                "aws-secretsmanager",
                secret_id="app/settings",
                json_key="API_CRED",
            ),
            _node(
                "aws-sm:app/settings#DB_PASS",
                "aws-secretsmanager",
                secret_id="app/settings",
                json_key="DB_PASS",
            ),
            _node("env:.:APP_SETTING", "env", name="APP_SETTING"),
        ],
        edges=[
            _edge("aws-sm:app/settings#PORT", "aws-sm:app/settings", "in-secret"),
            _edge("aws-sm:app/settings#API_CRED", "aws-sm:app/settings", "in-secret"),
            _edge("aws-sm:app/settings#DB_PASS", "aws-sm:app/settings", "in-secret"),
            _edge("env:.:APP_SETTING", "aws-sm:app/settings#API_CRED", "bound-to"),
        ],
    )
    in_path = tmp_path / "graph.json"
    out_path = tmp_path / "classified.json"
    in_path.write_text(to_json(graph))

    rc = main(["classify", str(in_path), "--read-values", "--json", str(out_path)])
    captured = capsys.readouterr()
    assert rc == 0

    saved_text = out_path.read_text()
    saved_doc = json.loads(saved_text)
    audit_text = audit.audit(saved_doc)
    ui_html = ui.page(saved_doc)

    forbidden = (
        planted_openai,
        "PlantSecretToken",
        "9876543210XyZ",
        "-".join(("sk", "proj")) + "-",
        planted_password,
        "SuperSecretDb",
        "7741",
    )
    for surface in (captured.out, captured.err, saved_text, audit_text, ui_html):
        for needle in forbidden:
            assert needle not in surface


@pytest.mark.parametrize(
    "bad_stdout",
    [
        "",
        "-".join(("sk", "proj", "leaked", "secret")),
        "value config:not-a-shape",
        "value credential:unknown-vendor",
        "value config:number extra",
        "field bad name config:number",
        "value config:number\nfield PORT config:number",
        "value config:number\nvalue config:boolean",
        "deadbeef" * 8 + " " + "deadbeef" * 8,
    ],
)
def test_parent_rejects_unexpected_hasher_output(monkeypatch, bad_stdout):
    monkeypatch.setattr(verify, "piped", lambda read, key, *asked: (bad_stdout, 0, ""))
    read = verify.how_to_read("aws-ssm:/app/port", OPTIONS)
    assert isinstance(read, verify.Read)
    result, why = classify.run_classify(read, KEY)
    assert result is None and why == classify.NOT_CLASSIFIED


# --- 4. Multi-key JSON bundles (AWS SM, Vault KV v1/v2, GCP SA JSON, edge cases) -----------------


def test_multikey_json_bundles_all_config_mixed_and_credential(tools):
    read = verify.how_to_read("aws-sm:app/bundle", OPTIONS)
    assert isinstance(read, verify.Read)

    # Uniform all-config bundle -> config:<shape>.
    (tools / "aws.secretsmanager.out").write_text(
        json.dumps(json.dumps({"PORT": 8080, "RETRIES": "3"}))
    )
    res, why = classify.run_classify(read, KEY)
    assert why == "" and res is not None
    assert res.shape == "config:number"
    assert res.fields == (("PORT", "config:number"), ("RETRIES", "config:number"))

    # Diverse all-config bundle -> config:mixed.
    (tools / "aws.secretsmanager.out").write_text(
        json.dumps(
            json.dumps(
                {
                    "PORT": 8080,
                    "ENABLED": True,
                    "HOST": "api.example.com",
                    "TIMEOUT": "30s",
                }
            )
        )
    )
    res, why = classify.run_classify(read, KEY)
    assert why == "" and res is not None
    assert res.shape == "config:mixed"
    assert dict(res.fields) == {
        "ENABLED": "config:boolean",
        "HOST": "config:domain",
        "PORT": "config:number",
        "TIMEOUT": "config:duration",
    }

    # Mixed bundle (config + opaque password) -> parent stays "mixed".
    (tools / "aws.secretsmanager.out").write_text(
        json.dumps(json.dumps({"PORT": "8080", "DB_PASS": "hunter2"}))
    )
    res, why = classify.run_classify(read, KEY)
    assert why == "" and res is not None
    assert res.shape == "mixed"
    assert dict(res.fields) == {"DB_PASS": "unknown", "PORT": "config:number"}

    # All-config values under a says_key field name -> parent stays "mixed", NOT config:*.
    (tools / "aws.secretsmanager.out").write_text(
        json.dumps(json.dumps({"PORT": "8080", "API_KEY": "123456"}))
    )
    res, why = classify.run_classify(read, KEY)
    assert why == "" and res is not None
    assert res.shape == "mixed"

    # Multi-vendor credentials in one bundle -> credential:mixed.
    openai_tok = "-".join(("sk", "proj", "AbCdEfGhIjKlMnOpQrStUvWx"))
    gh_tok = "_".join(("ghp", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"))
    (tools / "aws.secretsmanager.out").write_text(
        json.dumps(json.dumps({"A": openai_tok, "B": gh_tok, "PORT": "8080"}))
    )
    res, why = classify.run_classify(read, KEY)
    assert why == "" and res is not None
    assert res.shape == "credential:mixed"


def test_gcp_service_account_json_and_nested_credentials(tools):
    pem_head = "-" * 5 + "BEGIN " + "PRIVATE " + "KEY" + "-" * 5
    pem_tail = "-" * 5 + "END " + "PRIVATE " + "KEY" + "-" * 5
    pem = f"{pem_head}\nMIIBVQIBADAN\n{pem_tail}\n"
    sa_json = {
        "type": "service_account",
        "project_id": "demo-proj",
        "client_email": "svc@demo-proj.iam.gserviceaccount.com",
        "private_key": pem,
    }
    (tools / "aws.secretsmanager.out").write_text(json.dumps(json.dumps(sa_json)))
    read = verify.how_to_read("aws-sm:app/gcp-sa", OPTIONS)
    assert isinstance(read, verify.Read)
    res, why = classify.run_classify(read, KEY)
    assert why == "" and res is not None
    assert res.shape == "credential:private-key"
    assert dict(res.fields)["private_key"] == "credential:private-key"
    assert dict(res.fields)["client_email"] == "config:email"

    # Nested dict/list holding a credential vs benign nested dict/list.
    openai_tok = "-".join(("sk", "proj", "AbCdEfGhIjKlMnOpQrStUvWx"))
    (tools / "aws.secretsmanager.out").write_text(
        json.dumps(
            json.dumps(
                {
                    "nested_secret": {"items": [openai_tok]},
                    "nested_benign": {"items": ["a", "b"]},
                    "stringified_sa": json.dumps(sa_json),
                }
            )
        )
    )
    res, why = classify.run_classify(read, KEY)
    assert why == "" and res is not None
    assert dict(res.fields) == {
        "nested_benign": "unknown",
        "nested_secret": "credential:openai",
        "stringified_sa": "credential:private-key",
    }
    assert res.shape == "credential:mixed"


def test_unsafe_or_secret_like_json_key_names_emit_dash_and_never_leak(tools):
    secret_key_name = "_".join(("ghp", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"))
    payload = {
        "PORT": "8080",
        "bad key with spaces": "true",
        secret_key_name: "true",
    }
    (tools / "aws.secretsmanager.out").write_text(json.dumps(json.dumps(payload)))
    read = verify.how_to_read("aws-sm:app/weird-keys", OPTIONS)
    assert isinstance(read, verify.Read)
    res, why = classify.run_classify(read, KEY)
    assert why == "" and res is not None
    assert res.shape == "mixed"
    field_names = [name for name, _ in res.fields]
    assert field_names.count("-") == 2
    assert secret_key_name not in str(res)
    assert "bad key with spaces" not in str(res)


def test_empty_malformed_binary_and_vault_kv_v1_v2_edge_cases(tools):
    sm_read = verify.how_to_read("aws-sm:app/edge", OPTIONS)
    assert isinstance(sm_read, verify.Read)

    # Empty JSON object -> value unknown:-
    (tools / "aws.secretsmanager.out").write_text(json.dumps("{}"))
    res, why = classify.run_classify(sm_read, KEY)
    assert why == "" and res is not None and res.shape == "unknown" and res.fields == ()

    # Malformed JSON -> scalar fallback -> unknown.
    (tools / "aws.secretsmanager.out").write_text(json.dumps("{not valid json"))
    res, why = classify.run_classify(sm_read, KEY)
    assert why == "" and res is not None and res.shape == "unknown"

    # Binary AWS SM secret (SecretBinary -> SecretString is null) -> exit 7 message.
    (tools / "aws.secretsmanager.out").write_text("null\n")
    res, why = classify.run_classify(sm_read, KEY)
    assert res is None and "SecretBinary" in why

    # Vault KV v1 multi-field + KV v2 multi-field + single-field JSON bool/int + deleted KV v2.
    vault_whole = classify.how_to_read(classify.Candidate("vault:[kv]app/cfg", ("named",)), OPTIONS)
    assert isinstance(vault_whole, verify.Read) and vault_whole.mode == "vault-each"

    (tools / "vault.out").write_text(json.dumps({"data": {"PORT": 5432, "DEBUG": False}}))
    res, why = classify.run_classify(vault_whole, KEY)
    assert why == "" and res is not None and res.shape == "config:mixed"

    (tools / "vault.out").write_text(
        json.dumps(
            {
                "data": {
                    "data": {"PORT": 5432, "DEBUG": True},
                    "metadata": {"version": 2},
                }
            }
        )
    )
    res, why = classify.run_classify(vault_whole, KEY)
    assert why == "" and res is not None and res.shape == "config:mixed"

    # Single-field Vault read with JSON boolean / number.
    vault_field = classify.how_to_read(
        classify.Candidate("vault:[kv]app/cfg", ("named",), fields=("DEBUG",)), OPTIONS
    )
    assert isinstance(vault_field, verify.Read) and vault_field.mode == "vault"
    res, why = classify.run_classify(vault_field, KEY)
    assert (
        why == ""
        and res is not None
        and res.entry == "vault:[kv]app/cfg#DEBUG"
        and res.shape == "config:boolean"
    )

    # Deleted Vault KV v2 (`data: null`) -> exit 8 message.
    (tools / "vault.out").write_text(
        json.dumps(
            {"data": {"data": None, "metadata": {"version": 2, "deletion_time": "2026-01-01"}}}
        )
    )
    res, why = classify.run_classify(vault_whole, KEY)
    assert res is None and "deleted" in why


# --- 5. All 6 remote stores + GitHub refusal + safety guards -------------------------------------


def test_all_six_remote_stores_and_github_refusal(tools):
    (tools / "aws.secretsmanager.out").write_text(json.dumps("us-east-1") + "\n")
    (tools / "aws.out").write_text("8080\n")
    (tools / "az.out").write_text("true\r\n")
    (tools / "gcloud.out").write_text("30s")
    (tools / "databricks.out").write_text(
        json.dumps({"key": "k", "value": base64.b64encode(b"api.example.com").decode()})
    )
    (tools / "vault.out").write_text(
        json.dumps({"data": {"data": {"LOG": "info"}, "metadata": {"version": 1}}})
    )

    doc = _graph(
        nodes=[
            _node("aws-sm:app/region_val", "aws-secretsmanager", secret_id="app/region_val"),
            _node("aws-ssm:/app/port_val", "aws-ssm", name="/app/port_val"),
            _node("azure-kv:kv-prod/flag-val", "azure-keyvault", name="flag-val"),
            _node(
                "azure-kv:kv-prod/certificate:tls-cert",
                "azure-keyvault",
                name="tls-cert",
                object_type="certificate",
            ),
            _node("gcp-sm:demo-proj/timeout", "gcp-secretmanager", name="timeout"),
            _node("gcp-sm:demo-proj/locations/us-east1/reg", "gcp-secretmanager", name="reg"),
            _node(
                "databricks:[dbc-1.cloud.databricks.com]ml/endpoint-host",
                "databricks",
                key="endpoint-host",
            ),
            _node(
                "databricks-scope:dbc-1.cloud.databricks.com/ml",
                "databricks-scope",
                host="dbc-1.cloud.databricks.com",
                scope="ml",
                profile="ws-prod",
            ),
            _node("vault:[secret]app/cfg", "vault", path="app/cfg"),
            _node("vault:app/no-mount", "vault", path="app/no-mount"),
            _node("gh-secret:acme/repo:MY_ITEM", "github-actions-secret", name="MY_ITEM"),
        ],
    )

    # Default candidate selection skips GitHub, Azure non-secret, and structurally unreadable entries.
    found = classify.candidates(doc)
    entries = [c.entry for c in found]
    assert entries == [
        "aws-sm:app/region_val",
        "aws-ssm:/app/port_val",
        "azure-kv:kv-prod/flag-val",
        "databricks:[dbc-1.cloud.databricks.com]ml/endpoint-host",
        "gcp-sm:demo-proj/timeout",
        "vault:[secret]app/cfg",
    ]

    opts = verify.Options(databricks_profiles=classify.profiles(doc))
    plan_text = classify.plan(found, opts)
    assert "aws secretsmanager get-secret-value" in plan_text
    assert "aws ssm get-parameter" in plan_text
    assert "az keyvault secret show" in plan_text
    assert "gcloud secrets versions access" in plan_text
    assert "databricks secrets get-secret" in plan_text
    assert "--profile ws-prod" in plan_text
    assert "vault kv get" in plan_text
    assert "only where the profile keeps no history" in plan_text

    # CLI --databricks-profile HOST=PROFILE overrides the graph probe's profile.
    override_opts = verify.Options(
        databricks_profiles={**classify.profiles(doc), "dbc-1.cloud.databricks.com": "cli-override"}
    )
    assert "--profile cli-override" in classify.plan(found, override_opts)

    shapes, report, rc = classify.classify(found, opts, kept=no_history)
    assert rc == 0
    assert shapes["aws-sm:app/region_val"] == "config:region"
    assert shapes["aws-ssm:/app/port_val"] == "config:number"
    assert shapes["azure-kv:kv-prod/flag-val"] == "config:boolean"
    assert shapes["gcp-sm:demo-proj/timeout"] == "config:duration"
    assert shapes["databricks:[dbc-1.cloud.databricks.com]ml/endpoint-host"] == "config:domain"
    assert shapes["vault:[secret]app/cfg"] == "config:log-level"
    assert shapes["vault:[secret]app/cfg#LOG"] == "config:log-level"
    assert "Plain configuration (6):" in report

    # Explicitly naming GitHub or using --all reports why GitHub / unreadable entries are not classified.
    gh_only = classify.candidates(doc, named=["gh-secret:acme/repo:MY_ITEM"])
    assert "GitHub never gives a secret's value back" in classify.plan(gh_only, opts)
    _, gh_report, gh_rc = classify.classify(gh_only, opts, kept=no_history)
    assert gh_rc == 3 and "GitHub never gives a secret's value back" in gh_report


def test_safety_guards_aws_history_aws_account_and_vault_elsewhere(tools, monkeypatch):
    # AWS cli_history = enabled refuses read before executing secret command.
    doc_aws = _graph(
        nodes=[
            _node(
                "aws-sm:[111122223333/us-east-1]app/item",
                "aws-secretsmanager",
                secret_id="app/item",
            )
        ]
    )
    found_aws = classify.candidates(doc_aws)
    plan_text = classify.plan(found_aws, OPTIONS)
    assert "only where the profile reaches account 111122223333" in plan_text

    called = False

    def should_not_run(read, key):
        nonlocal called
        called = True
        return classify.run_classify(read, key)

    _, hist_report, hist_rc = classify.classify(
        found_aws,
        OPTIONS,
        run=should_not_run,
        kept=lambda _opts: "profile keeps cli_history = enabled",
    )
    assert hist_rc == 3 and "cli_history" in hist_report and not called

    # AWS account mismatch refuses read.
    _, acct_report, acct_rc = classify.classify(
        found_aws,
        OPTIONS,
        run=should_not_run,
        reaches=lambda _opts: "999988887777",
        kept=no_history,
    )
    assert acct_rc == 3 and "111122223333" in acct_report and not called

    # Vault server / namespace mismatch via vault_probe.elsewhere.
    monkeypatch.setenv("VAULT_ADDR", "https://vault-other.example.com:8200")
    doc_vault = _graph(
        nodes=[
            _node("vault:[secret]app/item", "vault", path="app/item"),
            _node(
                "vault-mount:secret",
                "vault-mount",
                mount="secret",
                address="https://vault-prod.example.com:8200",
                namespace="team-a",
            ),
        ],
        edges=[_edge("vault:[secret]app/item", "vault-mount:secret", "in-mount")],
    )
    found_vault = classify.candidates(doc_vault)
    assert found_vault[0].elsewhere != ""
    assert "not classified:" in classify.plan(found_vault, OPTIONS)
    _, vault_report, vault_rc = classify.classify(
        found_vault, OPTIONS, run=should_not_run, kept=no_history
    )
    assert vault_rc == 3 and not called and "vault-prod.example.com" in vault_report


# --- 6. Dry-run vs --read-values CLI contract ----------------------------------------------------


def test_cli_dry_run_reads_nothing_and_refuses_json_without_read_values(tools, tmp_path, capsys):
    graph = _graph(nodes=[_node("aws-ssm:/app/item", "aws-ssm", name="/app/item")])
    graph_path = tmp_path / "graph.json"
    graph_path.write_text(to_json(graph))

    rc = main(["classify", str(graph_path)])
    captured = capsys.readouterr()
    assert rc == 0
    assert "Nothing was read. Give --read-values to classify:" in captured.out
    assert "aws ssm get-parameter" in captured.out
    assert not (tools / "aws.argv").exists()

    rc_json = main(["classify", str(graph_path), "--json", str(tmp_path / "out.json")])
    captured_json = capsys.readouterr()
    assert rc_json == 2
    assert "--read-values" in captured_json.err
    assert not (tools / "aws.argv").exists()


def test_cli_read_values_warning_json_dash_json_file_and_field_scoping(tools, tmp_path, capsys):
    (tools / "aws.secretsmanager.out").write_text(
        json.dumps(json.dumps({"PORT": "8080", "OTHER": "hunter2"}))
    )
    graph = _graph(
        nodes=[
            _node("aws-sm:app/cfg", "aws-secretsmanager", secret_id="app/cfg"),
            _node(
                "aws-sm:app/cfg#PORT", "aws-secretsmanager", secret_id="app/cfg", json_key="PORT"
            ),
            _node(
                "aws-sm:app/cfg#OTHER", "aws-secretsmanager", secret_id="app/cfg", json_key="OTHER"
            ),
        ],
        edges=[
            _edge("aws-sm:app/cfg#PORT", "aws-sm:app/cfg", "in-secret"),
            _edge("aws-sm:app/cfg#OTHER", "aws-sm:app/cfg", "in-secret"),
        ],
    )
    graph_path = tmp_path / "graph.json"
    graph_path.write_text(to_json(graph))

    # --json - writes ONLY JSON to stdout and prints audit-trail warning on stderr.
    rc = main(
        [
            "classify",
            str(graph_path),
            "--entry",
            "aws-sm:app/cfg#PORT",
            "--read-values",
            "--json",
            "-",
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert "last-retrieved date becomes today" in captured.err
    assert "Vault audit logs record the access" in captured.err
    parsed = json.loads(captured.out)
    nodes_by_id = {n["id"]: n for n in parsed["nodes"]}
    assert nodes_by_id["aws-sm:app/cfg#PORT"]["attrs"]["value_shape"] == "config:number"
    assert nodes_by_id["aws-sm:app/cfg#PORT"]["attrs"]["non_secret"] == "yes"
    # Field scoping: OTHER and parent were NOT modified.
    assert "value_shape" not in nodes_by_id["aws-sm:app/cfg#OTHER"]["attrs"]
    assert "value_shape" not in nodes_by_id["aws-sm:app/cfg"]["attrs"]

    # --json FILE writes JSON to FILE and human report to stdout.
    out_file = tmp_path / "annotated.json"
    rc2 = main(
        [
            "classify",
            str(graph_path),
            "--entry",
            "aws-sm:app/cfg#PORT",
            "--read-values",
            "--json",
            str(out_file),
        ]
    )
    captured2 = capsys.readouterr()
    assert rc2 == 0
    assert "Plain configuration (1):" in captured2.out
    assert json.loads(out_file.read_text())["nodes"] == parsed["nodes"]

    # Requesting a non-existent #FIELD returns exit 3 and explains why.
    rc3 = main(
        [
            "classify",
            str(graph_path),
            "--entry",
            "aws-sm:app/cfg#MISSING",
            "--read-values",
        ]
    )
    captured3 = capsys.readouterr()
    assert rc3 == 3 and "secret has no field MISSING" in captured3.out


def test_cli_exit_codes_invalid_entry_empty_candidates_and_partial_failure(tools, tmp_path, capsys):
    # Invalid --entry -> exit 2.
    empty_graph = _graph(nodes=[])
    empty_path = tmp_path / "empty.json"
    empty_path.write_text(to_json(empty_graph))

    rc_bad = main(["classify", str(empty_path), "--entry", "not-a-store-id"])
    assert rc_bad == 2
    assert "is not a store entry" in capsys.readouterr().err

    # 0 candidates -> exit 0.
    rc_zero = main(["classify", str(empty_path)])
    assert rc_zero == 0
    assert "No remote store entry" in capsys.readouterr().out

    # Partial failure (one readable + one GitHub) -> exit 3, partial result still saved to --json.
    (tools / "aws.out").write_text("8080\n")
    mixed_graph = _graph(
        nodes=[
            _node("aws-ssm:/app/port", "aws-ssm", name="/app/port"),
            _node("gh-secret:acme/repo:ITEM", "github-actions-secret", name="ITEM"),
        ]
    )
    mixed_path = tmp_path / "mixed.json"
    out_path = tmp_path / "partial.json"
    mixed_path.write_text(to_json(mixed_graph))

    rc_part = main(["classify", str(mixed_path), "--all", "--read-values", "--json", str(out_path)])
    captured = capsys.readouterr()
    assert rc_part == 3
    assert "Plain configuration (1):" in captured.out
    assert "Not classified: gh-secret:acme/repo:ITEM:" in captured.out
    saved = json.loads(out_path.read_text())
    assert saved["nodes"][0]["attrs"]["value_shape"] == "config:number"


def test_default_scan_and_ui_have_no_read_values_and_never_run_verify(tmp_path, monkeypatch):
    parser = build_parser()
    subparsers = next(
        action
        for action in parser._actions
        if isinstance(action, type(parser._subparsers._group_actions[0]))
    )
    for cmd in ("scan", "ui"):
        cmd_parser = subparsers.choices[cmd]
        flags = {opt for action in cmd_parser._actions for opt in action.option_strings}
        assert "--read-values" not in flags

    def boom(*_args, **_kwargs):
        raise AssertionError("verify.piped must never be called during scan/ui")

    monkeypatch.setattr(verify, "piped", boom)
    (tmp_path / "app.py").write_text("import os\nx = os.environ['APP_SETTING']\n")
    doc = scan(str(tmp_path))
    assert ui.page(doc)


# --- 7. Graph integration (`apply_value_shapes`, audit, ui) --------------------------------------


def test_apply_value_shapes_invariants_sinks_says_key_and_credential_stripping():
    doc = _graph(
        nodes=[
            # Ambiguous config entry -> demoted + propagates to k8s-secret and env.
            _node("aws-ssm:/app/retry_limit", "aws-ssm", name="/app/retry_limit"),
            _node("k8s-secret:prod/app/RETRY_LIMIT", "k8s-secret", key="RETRY_LIMIT"),
            _node("env:.:RETRY_LIMIT", "env", name="RETRY_LIMIT"),
            # k8s-secret also filled by a sealed secret file -> MUST NOT be demoted (FILLS check).
            _node("k8s-secret:prod/app/DUAL_KEY", "k8s-secret", key="DUAL_KEY"),
            _node("file:secrets/sealed.yaml", "file"),
            # Entry in credential sink -> MUST NOT be demoted even if shape is config:number.
            _node("aws-ssm:/app/sink_val", "aws-ssm", name="/app/sink_val"),
            _node("env:.:SINK_ENV", "env", name="SINK_ENV"),
            _node("provider:openai", "provider"),
            # Stated copy of a credential (831e838) -> MUST NOT be demoted even if shape is config:number.
            _node("credential:prod-key", "credential", label="prod-key"),
            _node("aws-sm:app/copied", "aws-secretsmanager", secret_id="app/copied"),
            _node(
                "aws-sm:app/copied#item",
                "aws-secretsmanager",
                secret_id="app/copied",
                json_key="item",
            ),
            # says_key / vendor_key protection -> MUST NOT be demoted even if shape is config:number.
            _node("aws-ssm:/app/db_password", "aws-ssm", name="/app/db_password"),
            _node("aws-ssm:/app/openai_api_key", "aws-ssm", name="/app/openai_api_key"),
            # Unknown preserves pre-existing name-based non_secret="yes".
            _node(
                "aws-ssm:/app/docker_username",
                "aws-ssm",
                name="/app/docker_username",
                non_secret="yes",
            ),
            # Real credential stored under misleading *_EMAIL name -> strips non_secret across graph!
            _node(
                "aws-sm:app/service_email",
                "aws-secretsmanager",
                secret_id="app/service_email",
                non_secret="yes",
            ),
            _node(
                "aws-sm:app/service_email#private_key",
                "aws-secretsmanager",
                secret_id="app/service_email",
                json_key="private_key",
                non_secret="yes",
            ),
            _node(
                "k8s-secret:prod/app/SERVICE_EMAIL",
                "k8s-secret",
                key="SERVICE_EMAIL",
                non_secret="yes",
            ),
            _node("env:.:SERVICE_EMAIL", "env", name="SERVICE_EMAIL", non_secret="yes"),
        ],
        edges=[
            _edge("k8s-secret:prod/app/RETRY_LIMIT", "aws-ssm:/app/retry_limit", "synced-from"),
            _edge("env:.:RETRY_LIMIT", "k8s-secret:prod/app/RETRY_LIMIT", "bound-to"),
            _edge("k8s-secret:prod/app/DUAL_KEY", "aws-ssm:/app/retry_limit", "synced-from"),
            _edge("k8s-secret:prod/app/DUAL_KEY", "file:secrets/sealed.yaml", "sealed-in-file"),
            _edge("env:.:SINK_ENV", "aws-ssm:/app/sink_val", "bound-to"),
            _edge("env:.:SINK_ENV", "provider:openai", "sent-to"),
            _edge("aws-sm:app/copied", "credential:prod-key", "copy-of"),
            _edge("aws-sm:app/copied#item", "aws-sm:app/copied", "in-secret"),
            _edge("aws-sm:app/service_email#private_key", "aws-sm:app/service_email", "in-secret"),
            _edge("k8s-secret:prod/app/SERVICE_EMAIL", "aws-sm:app/service_email", "synced-from"),
            _edge("env:.:SERVICE_EMAIL", "k8s-secret:prod/app/SERVICE_EMAIL", "bound-to"),
        ],
    )
    original = copy.deepcopy(doc)
    updated = link.apply_value_shapes(
        doc,
        {
            "aws-ssm:/app/retry_limit": "config:number",
            "aws-ssm:/app/sink_val": "config:number",
            "aws-sm:app/copied": "config:number",
            "aws-sm:app/copied#item": "config:number",
            "aws-ssm:/app/db_password": "config:number",
            "aws-ssm:/app/openai_api_key": "config:region",
            "aws-ssm:/app/docker_username": "unknown",
            "aws-sm:app/service_email#private_key": "credential:private-key",
            "aws-sm:app/unreferenced_remote_key": "config:number",
        },
    )

    # Pure function, schema preserved, no new top-level keys, no synthetic nodes created.
    assert doc == original
    assert updated["schema"] == model.SCHEMA
    assert "credential_sinks" not in updated
    by_id = {n["id"]: n["attrs"] for n in updated["nodes"]}
    assert "aws-sm:app/unreferenced_remote_key" not in by_id

    # Config entry demoted and propagated to k8s-secret and env, but NOT to DUAL_KEY.
    assert by_id["aws-ssm:/app/retry_limit"]["non_secret"] == "yes"
    assert by_id["k8s-secret:prod/app/RETRY_LIMIT"]["non_secret"] == "yes"
    assert by_id["env:.:RETRY_LIMIT"]["non_secret"] == "yes"
    assert "non_secret" not in by_id["k8s-secret:prod/app/DUAL_KEY"]

    # Sink, copy-of credential, says_key, and vendor_key stay secret.
    assert by_id["aws-ssm:/app/sink_val"]["value_shape"] == "config:number"
    assert "non_secret" not in by_id["aws-ssm:/app/sink_val"]
    assert "non_secret" not in by_id["aws-sm:app/copied"]
    assert "non_secret" not in by_id["aws-sm:app/copied#item"]
    assert "non_secret" not in by_id["aws-ssm:/app/db_password"]
    assert "non_secret" not in by_id["aws-ssm:/app/openai_api_key"]

    # Unknown preserves pre-existing non_secret="yes".
    assert by_id["aws-ssm:/app/docker_username"]["non_secret"] == "yes"
    assert by_id["aws-ssm:/app/docker_username"]["value_shape"] == "unknown"

    # Credential strips pre-existing non_secret="yes" across field -> parent -> k8s-secret -> env.
    assert "non_secret" not in by_id["aws-sm:app/service_email#private_key"]
    assert "non_secret" not in by_id["aws-sm:app/service_email"]
    assert "non_secret" not in by_id["k8s-secret:prod/app/SERVICE_EMAIL"]
    assert "non_secret" not in by_id["env:.:SERVICE_EMAIL"]

    # Invalid shape label raises ValueError.
    with pytest.raises(ValueError, match="unknown value shape"):
        link.apply_value_shapes(doc, {"aws-ssm:/app/retry_limit": "entropy:low"})


def test_apply_value_shapes_end_to_end_with_audit_and_ui(tmp_path):
    (tmp_path / "app.py").write_text(
        "import os\nx = os.environ['RETRY_LIMIT']\ny = os.environ['SERVICE_EMAIL']\nprint(x, y)\n"
    )
    (tmp_path / "task-definition.json").write_text(
        json.dumps(
            {
                "family": "svc",
                "containerDefinitions": [
                    {
                        "name": "web",
                        "image": "example/web:1",
                        "secrets": [
                            {
                                "name": "RETRY_LIMIT",
                                "valueFrom": "/app/retry_limit",
                            },
                            {
                                "name": "SERVICE_EMAIL",
                                "valueFrom": "/app/service_email",
                            },
                        ],
                    }
                ],
            }
        )
    )
    doc = scan(str(tmp_path))
    retry_id = next(n["id"] for n in doc["nodes"] if n["id"].endswith("/app/retry_limit"))
    email_id = next(n["id"] for n in doc["nodes"] if n["id"].endswith("/app/service_email"))
    before = audit.audit(doc)
    assert f"{retry_id}   stored in a secret store, looks like non-secret config" not in before
    assert f"{email_id}   stored in a secret store, looks like non-secret config" in before

    updated = link.apply_value_shapes(
        doc,
        {
            retry_id: "config:number",
            email_id: "credential:openai",
        },
    )
    after = audit.audit(updated)
    assert f"{retry_id}   stored in a secret store, looks like non-secret config" in after
    assert f"{email_id}   stored in a secret store, looks like non-secret config" not in after
    assert email_id in after
    html = ui.page(updated)
    assert email_id in html


# --- 8. Error, timeout, empty, and MAX_VALUE_BYTES handling --------------------------------------


def test_error_missing_tool_scrubbed_stderr_timeout_oversize_and_empty(tools, monkeypatch):
    read = verify.how_to_read("aws-ssm:/app/item", OPTIONS)
    assert isinstance(read, verify.Read)

    # Empty value -> exit 5.
    (tools / "aws.out").write_text("   \n")
    res, why = classify.run_classify(read, KEY)
    assert res is None and "empty" in why

    # Oversize value > MAX_VALUE_BYTES -> exit 3.
    (tools / "aws.out").write_bytes(b"a" * (verify.MAX_VALUE_BYTES + 10))
    res, why = classify.run_classify(read, KEY)
    assert res is None and str(verify.MAX_VALUE_BYTES) in why

    # Tool non-zero exit with secret-looking stderr -> scrubbed / never leaked.
    leaked = "-".join(("sk", "proj", "SuperSecretStderrLeak123456"))
    (tools / "aws.out").write_text("")
    (tools / "aws.err").write_text(f"AccessDeniedException: Authorization: Bearer {leaked}\n")
    (tools / "aws.code").write_text("1")
    res, why = classify.run_classify(read, KEY)
    assert res is None and why != ""
    assert leaked not in why
    (tools / "aws.code").unlink()
    (tools / "aws.err").unlink()

    # Timeout -> clean error message.
    monkeypatch.setattr(verify, "TIMEOUT_SECONDS", 0.2)
    slow_read = verify.Read("aws-ssm:/app/slow", ("slow",), "raw")
    res, why = classify.run_classify(slow_read, KEY)
    assert res is None and "no answer in 0.2 seconds" in why

    # Missing CLI tool -> clean refusal.
    missing_read = verify.Read("aws-ssm:/app/missing", ("definitely-no-such-tool-xyz",), "raw")
    res, why = classify.run_classify(missing_read, KEY)
    assert res is None and "definitely-no-such-tool-xyz" in why


# --- 9. Remaining branch & edge-case coverage for classify, cli, and link -------------------------


def test_classify_edge_branches_and_plan_variants(monkeypatch):
    # _summarize_bundle fallback to "unknown" and _describe_shape non-prefixed fallback
    assert classify._summarize_bundle([("k", "unknown")]) == "unknown"
    assert classify._describe_shape("unknown") == "unknown"

    # _node_is_ambiguous branches: non_secret, sink, azure non-secret object_type, empty own fallback
    assert not classify._node_is_ambiguous(
        _node("aws-ssm:/a/b", "aws-ssm", name="/a/b", non_secret="yes"), set()
    )
    assert not classify._node_is_ambiguous(
        _node("aws-ssm:/a/b", "aws-ssm", name="/a/b"), {"aws-ssm:/a/b"}
    )
    assert not classify._node_is_ambiguous(
        _node("azure-kv:v/c", "azure-keyvault", name="c", object_type="certificate"), set()
    )
    assert classify._node_is_ambiguous(
        _node("gh:org/repo/plain_name", "github-actions-secret", automatic="yes"), set()
    )
    assert not classify._node_is_ambiguous(
        _node("no_colon_id", "github-actions-secret", automatic="yes"), set()
    )

    # candidates: invalid field after #, non-dict node, named not in graph, named + every, non-ambiguous readable
    with pytest.raises(ValueError, match="plain field"):
        classify.candidates(_graph([]), named=["vault:kv/a#bad field"])

    doc = _graph(
        [
            "not-a-dict",  # type: ignore[list-item]
            _node("aws-ssm:/app/api_key", "aws-ssm", name="/app/api_key"),
            _node("aws-ssm:/app/domain", "aws-ssm", name="/app/domain"),
        ]
    )
    default_found = classify.candidates(doc)
    assert [c.entry for c in default_found] == ["aws-ssm:/app/domain"]

    named_every = classify.candidates(
        doc, named=["aws-ssm:/app/domain", "aws-ssm:/missing"], every=True
    )
    by_entry = {c.entry: c for c in named_every}
    assert "not in the graph" in by_entry["aws-ssm:/missing"].why
    assert by_entry["aws-ssm:/app/domain"].why == ("named",)
    assert "every entry was asked for" in by_entry["aws-ssm:/app/api_key"].why

    # plan() field formatting branches: vault-each with fields, vault single field (how.field), aws-sm with field
    plan_candidates = classify.candidates(
        _graph([]),
        named=[
            "vault:[kv]app#A",
            "vault:[kv]app#B",
            "vault:[kv]one#ONLY",
            "aws-sm:my/secret#FIELD",
        ],
    )
    plan_text = classify.plan(plan_candidates, OPTIONS)
    assert "every field, fields A, B" in plan_text
    assert "vault, field ONLY" in plan_text
    assert "json-string, field FIELD" in plan_text

    # run_classify malformed output modes for vault-each and vault
    monkeypatch.setattr(verify, "piped", lambda read, key, mode: ("value config:domain\n", 0, ""))
    res, why = classify.run_classify(verify.Read("vault:[kv]app", ("vault",), "vault-each"), KEY)
    assert res is None and why == classify.NOT_CLASSIFIED

    monkeypatch.setattr(
        verify,
        "piped",
        lambda read, key, mode: ("value config:domain\nvalue config:domain\n", 0, ""),
    )
    res, why = classify.run_classify(
        verify.Read("vault:[kv]app#A", ("vault",), "vault", field="A"), KEY
    )
    assert res is None and why == classify.NOT_CLASSIFIED

    # classify() empty found, runner failure (both single-field and whole), single-field vault hit,
    # mixed & unknown report sections, and "-" field skipped
    shapes, report, code = classify.classify([], OPTIONS)
    assert shapes == {} and code == 0 and "No remote store entries were classified." in report

    cands = classify.candidates(
        _graph([]),
        named=[
            "aws-ssm:/fail_whole",
            "aws-sm:fail_field#F1",
            "vault:[kv]one#ONLY",
            "aws-sm:mixed_bundle",
            "aws-ssm:/opaque",
        ],
    )

    def fake_run(read: verify.Read, _key: bytes):
        if "fail_whole" in read.entry or "fail_field" in read.entry:
            return None, "denied"
        if read.entry == "vault:[kv]one#ONLY":
            return classify.Classified("vault:[kv]one#ONLY", "config:domain"), ""
        if read.entry == "aws-sm:mixed_bundle":
            return (
                classify.Classified(
                    "aws-sm:mixed_bundle",
                    "mixed",
                    (("CFG", "config:domain"), ("-", "unknown")),
                ),
                "",
            )
        return classify.Classified("aws-ssm:/opaque", "unknown"), ""

    shapes, report, code = classify.classify(cands, OPTIONS, run=fake_run, key=KEY, kept=no_history)
    assert code == 3
    assert shapes["vault:[kv]one#ONLY"] == "config:domain"
    assert "aws-sm:mixed_bundle#-" not in shapes
    assert "Mixed bundles (1):" in report
    assert "Opaque / unknown (1):" in report
    assert "Not classified: aws-ssm:/fail_whole: denied" in report
    assert "Not classified: aws-sm:fail_field#F1: denied" in report


def test_cli_classify_dir_and_empty_candidates_json(tmp_path: Path, capsys):
    # Directory source (hits _scan branch in _classify_values)
    (tmp_path / "app.py").write_text("import os\nx = os.environ['PLAIN_PORT']\n")
    assert main(["classify", str(tmp_path)]) == 0
    assert (
        "No remote store entry in the graph is an ambiguous candidate." in capsys.readouterr().out
    )

    # Empty candidates with --read-values --json - and --json <file>
    graph_path = tmp_path / "graph.json"
    graph_path.write_text(to_json(_graph([])))
    assert main(["classify", str(graph_path), "--read-values", "--json", "-"]) == 0
    stdout_doc = json.loads(capsys.readouterr().out)
    assert stdout_doc["nodes"] == []

    out_path = tmp_path / "out.json"
    assert main(["classify", str(graph_path), "--read-values", "--json", str(out_path)]) == 0
    assert (
        "No remote store entry in the graph is an ambiguous candidate." in capsys.readouterr().out
    )
    assert json.loads(out_path.read_text())["nodes"] == []


def test_link_store_own_name_sinks_and_apply_value_shapes_branches():
    # _store_own_name across all store kinds and fallbacks
    assert link._store_own_name("github-actions-secret", {"automatic": "yes"}, "gh:x") == ""
    assert (
        link._store_own_name("github-actions-secret", {"name": "MY_SECRET"}, "gh:x") == "MY_SECRET"
    )
    assert link._store_own_name("github-actions-secret", {}, "gh:MY_SECRET") == "MY_SECRET"
    assert link._store_own_name("k8s-secret", {"key": "K"}) == "K"
    assert link._store_own_name("vault", {"field": "F"}) == "F"
    assert link._store_own_name("vault", {}, "vault:[kv]a/b#F") == "F"
    assert link._store_own_name("vault", {}, "vault:[kv]a/b") == "b"
    assert link._store_own_name("aws-secretsmanager", {}, "aws-sm:a/b#F") == "F"
    assert link._store_own_name("aws-secretsmanager", {}, "aws-sm:a/b") == "b"
    assert link._store_own_name("aws-ssm", {}, "aws-ssm:/a/b") == "b"
    assert link._store_own_name("azure-keyvault", {"object_type": "key"}, "azure-kv:v/k") == ""
    assert link._store_own_name("azure-keyvault", {}, "azure-kv:v/certificate:c") == ""
    assert link._store_own_name("azure-keyvault", {}, "azure-kv:v/s") == "s"
    assert link._store_own_name("databricks", {}, "databricks:s/k#F") == "F"
    assert link._store_own_name("databricks", {}, "databricks:s/k") == "k"
    assert link._store_own_name("external", {"property": "P"}) == "P"
    assert link._store_own_name("external", {"key": "a/b"}) == "b"
    assert link._store_own_name("other-kind", {}) == ""

    # credential_sinks: non-dict edge, reads with says_key, non-sink sent-to host, downstream propagation
    sink_doc = _graph(
        [
            _node("env:.:A", "env", name="A"),
            _node("env:.:B", "env", name="B"),
            _node("host:api.example.com", "host"),
            _node("aws-ssm:/cred", "aws-ssm", name="/cred", value_shape="credential:openai"),
            _node("k8s-secret:ns/s#k", "k8s-secret", key="k"),
            _node("env:.:C", "env", name="C"),
        ],
        [
            "not-a-dict",  # type: ignore[list-item]
            _edge("file:app.py", "env:.:A", "reads", how="with api_key"),
            _edge("env:.:B", "host:api.example.com", "sent-to", through="header X-Custom"),
            _edge("k8s-secret:ns/s#k", "aws-ssm:/cred", "synced-from"),
            _edge("env:.:C", "k8s-secret:ns/s#k", "bound-to"),
            _edge("env:.:C", "aws-ssm:/cred", "bound-to"),
        ],
    )
    sinks = link.credential_sinks(sink_doc)
    assert "env:.:A" in sinks
    assert "env:.:B" not in sinks
    assert {"aws-ssm:/cred", "k8s-secret:ns/s#k", "env:.:C"} <= sinks

    # apply_value_shapes: non-dict edge, missing cred_proven node, parent config ok vs not ok,
    # k8s-secret without full config sources, env with says_key name, env with unverified target
    parent_doc = _graph(
        [
            _node("aws-sm:ok_parent", "aws-secretsmanager", secret_id="ok_parent"),
            _node(
                "aws-sm:ok_parent#CFG", "aws-secretsmanager", secret_id="ok_parent", json_key="CFG"
            ),
            _node("aws-sm:bad_parent", "aws-secretsmanager", secret_id="bad_parent"),
            _node(
                "aws-sm:bad_parent#UNK",
                "aws-secretsmanager",
                secret_id="bad_parent",
                json_key="UNK",
            ),
            _node("aws-ssm:/missing_src", "aws-ssm", name="/missing_src"),
            _node("k8s-secret:ns/unsynced#k", "k8s-secret", key="k"),
            _node("env:.:OPENAI_API_KEY", "env", name="OPENAI_API_KEY"),
            _node("env:.:UNBOUND_CFG", "env", name="UNBOUND_CFG"),
            _node("aws-ssm:/cred2", "aws-ssm", name="/cred2"),
        ],
        [
            "not-a-dict",  # type: ignore[list-item]
            _edge("aws-sm:ok_parent#CFG", "aws-sm:ok_parent", "in-secret"),
            _edge("aws-sm:bad_parent#UNK", "aws-sm:bad_parent", "in-secret"),
            _edge("k8s-secret:ns/unsynced#k", "aws-ssm:/missing_src", "synced-from"),
            _edge("env:.:UNBOUND_CFG", "k8s-secret:ns/unsynced#k", "bound-to"),
            _edge("missing:node", "aws-ssm:/cred2", "bound-to"),
        ],
    )
    updated = link.apply_value_shapes(
        parent_doc,
        {
            "aws-sm:ok_parent#CFG": "config:domain",
            "aws-sm:ok_parent": "config:domain",
            "aws-sm:bad_parent#UNK": "unknown",
            "aws-sm:bad_parent": "config:domain",
            "aws-ssm:/cred2": "credential:openai",
        },
    )
    by_id = {n["id"]: n for n in updated["nodes"]}
    assert by_id["aws-sm:ok_parent"]["attrs"].get("non_secret") == "yes"
    assert by_id["aws-sm:bad_parent"]["attrs"].get("non_secret") is None
    assert by_id["k8s-secret:ns/unsynced#k"]["attrs"].get("non_secret") is None
    assert by_id["env:.:OPENAI_API_KEY"]["attrs"].get("non_secret") is None
    assert by_id["env:.:UNBOUND_CFG"]["attrs"].get("non_secret") is None
