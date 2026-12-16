"""Tests for `keylineage.naming.check`: evaluation, auto-inference, idempotency, wrong-provider, and collisions."""

from __future__ import annotations

import json

from conftest import write_tree

from keylineage.cli import main
from keylineage.naming.check import (
    DERIVED_POLICY_HEADER,
    _credential,
    _parse_compliant,
    check_json,
    check_text,
    collect_repo_words,
    derive_default_policy,
    evaluate,
    secret_proof,
)
from keylineage.naming.policy import default_policy, load_policy_bytes
from keylineage.scan import scan

POLICY_TOML = """\
[naming]
separator = "__"
segments = ["provider", "instance", "role"]
optional = ["sub_category"]

[naming.providers]
pinecone = "PINECONE"
databricks = "DATABRICKS"
openai = "OPENAI"

[naming.schemas.databricks]
segments = ["provider", "workspace", "project", "role"]
optional = ["sub_category"]

[naming.schemas.pinecone]
segments = ["provider", "project", "role"]

[naming.instances.databricks]
"adb-111.1.azuredatabricks.net" = "A"
"adb-222.2.azuredatabricks.net" = "B"

[naming.projects]
"app" = "etl"

[naming.keys."VECTOR_STORE_PC"]
project = "semantic_search"
role = "ProjectEditor"

[naming.keys."DBX_A"]
role = "admin"

[naming.keys."DBX_B"]
workspace = "B"
role = "reader"
"""


def _policy(toml: str = POLICY_TOML):
    return load_policy_bytes(toml.encode("utf-8"))


def test_evaluate_infers_provider_workspace_project_and_recognizes_compliant_idempotently():
    doc = {
        "repositories": ["app"],
        "nodes": [
            {
                "id": "env:app:VECTOR_STORE_PC",
                "kind": "env",
                "attrs": {"repository": "app", "name": "VECTOR_STORE_PC"},
            },
            {"id": "env:app:DBX_A", "kind": "env", "attrs": {"repository": "app", "name": "DBX_A"}},
            {
                "id": "env:app:PINECONE__ALREADY__OK",
                "kind": "env",
                "attrs": {"repository": "app", "name": "PINECONE__ALREADY__OK"},
            },
            {
                "id": "env:app:OPENAI__WRONG__KEY",
                "kind": "env",
                "attrs": {"repository": "app", "name": "OPENAI__WRONG__KEY"},
            },
            {
                "id": "env:app:NO_META_PC",
                "kind": "env",
                "attrs": {"repository": "app", "name": "NO_META_PC"},
            },
            {
                "id": "env:app:MYSTERY_KEY",
                "kind": "env",
                "attrs": {"repository": "app", "name": "MYSTERY_KEY"},
            },
            {
                "id": "env:app:MULTI_PROV",
                "kind": "env",
                "attrs": {"repository": "app", "name": "MULTI_PROV"},
            },
            {"id": "provider:pinecone", "kind": "provider", "attrs": {}},
            {"id": "provider:databricks", "kind": "provider", "attrs": {}},
            {"id": "provider:openai", "kind": "provider", "attrs": {}},
            {
                "id": "operation:dbx:jobs",
                "kind": "operation",
                "attrs": {"host": "adb-111.1.azuredatabricks.net"},
            },
            {
                "id": "databricks:[adb-111.1.azuredatabricks.net]ml/tok",
                "kind": "databricks",
                "attrs": {},
            },
            {
                "id": "databricks-scope:adb-111.1.azuredatabricks.net/ml",
                "kind": "databricks-scope",
                "attrs": {
                    "host": "adb-111.1.azuredatabricks.net",
                    "workspace": "adb-111.1.azuredatabricks.net",
                },
            },
        ],
        "edges": [
            {"src": "env:app:VECTOR_STORE_PC", "dst": "provider:pinecone", "kind": "sent-to"},
            {"src": "env:app:DBX_A", "dst": "operation:dbx:jobs", "kind": "sent-to"},
            {"src": "operation:dbx:jobs", "dst": "provider:databricks", "kind": "on"},
            {
                "src": "env:app:DBX_A",
                "dst": "databricks:[adb-111.1.azuredatabricks.net]ml/tok",
                "kind": "bound-to",
            },
            {
                "src": "databricks:[adb-111.1.azuredatabricks.net]ml/tok",
                "dst": "databricks-scope:adb-111.1.azuredatabricks.net/ml",
                "kind": "in-scope",
            },
            {"src": "env:app:PINECONE__ALREADY__OK", "dst": "provider:pinecone", "kind": "sent-to"},
            {"src": "env:app:OPENAI__WRONG__KEY", "dst": "provider:pinecone", "kind": "sent-to"},
            {"src": "env:app:NO_META_PC", "dst": "provider:pinecone", "kind": "sent-to"},
            {"src": "env:app:MULTI_PROV", "dst": "provider:pinecone", "kind": "sent-to"},
            {"src": "env:app:MULTI_PROV", "dst": "provider:openai", "kind": "sent-to"},
        ],
    }
    report = evaluate(doc, _policy())
    by_name = {item["name"]: item for item in report["items"]}

    assert by_name["VECTOR_STORE_PC"]["status"] == "rename"
    assert by_name["VECTOR_STORE_PC"]["target"] == "PINECONE__SEMANTIC_SEARCH__PROJECT_EDITOR"

    # Databricks workspace "A" inferred from proven host, project "ETL" from [naming.projects], role "ADMIN" from [naming.keys]
    assert by_name["DBX_A"]["status"] == "rename"
    assert by_name["DBX_A"]["target"] == "DATABRICKS__A__ETL__ADMIN"

    # Already-compliant name recognized with zero [naming.keys] entry
    assert by_name["PINECONE__ALREADY__OK"]["status"] == "compliant"
    assert by_name["PINECONE__ALREADY__OK"]["compliant"] is True

    # Syntactically compliant name whose sent-to proves a different provider
    assert by_name["OPENAI__WRONG__KEY"]["status"] == "wrong-provider"
    assert by_name["OPENAI__WRONG__KEY"]["provider"] == "pinecone"

    # Provider proven, project defaulted from repo, role still missing -> never guessed!
    assert by_name["NO_META_PC"]["status"] == "needs-metadata"
    assert by_name["NO_META_PC"]["missing_fields"] == ["role"]

    # The name says it holds a key, and nothing proves it: no rename is planned for it
    assert by_name["MYSTERY_KEY"]["status"] == "not-proven"
    # Checked as every name was before, neither sent-to nor policy names a provider
    assert {i["name"]: i["status"] for i in evaluate(doc, _policy(), all_names=True)["items"]}[
        "MYSTERY_KEY"
    ] == "missing-provider"

    # Conflicting sent-to providers
    assert by_name["MULTI_PROV"]["status"] == "ambiguous-provider"

    text = check_text(report)
    assert "keylineage naming check: 1 compliant, 6 non-compliant (7 total)" in text
    assert "PINECONE__SEMANTIC_SEARCH__PROJECT_EDITOR" in text
    assert json.loads(check_json(report)) == report


def test_evaluate_idempotency_for_unregistered_provider_and_single_underscore_escape_hatch():
    policy_single = _policy(
        '[naming]\nseparator = "_"\nsegments = ["provider", "project", "role"]\n[naming.providers]\npinecone = "PINECONE"\n'
    )
    doc = {
        "repositories": ["."],
        "nodes": [
            {
                "id": "env:PINECONE_SEMANTIC_SEARCH_EDITOR",
                "kind": "env",
                "attrs": {"repository": ".", "name": "PINECONE_SEMANTIC_SEARCH_EDITOR"},
            },
            {
                "id": "env:PINECONE_BAD",
                "kind": "env",
                "attrs": {"repository": ".", "name": "PINECONE_BAD"},
            },
            {
                "id": "env:PINECONE__DOUBLE",
                "kind": "env",
                "attrs": {"repository": ".", "name": "PINECONE__DOUBLE"},
            },
            {"id": "env:1BAD_KEY", "kind": "env", "attrs": {"repository": ".", "name": "1BAD_KEY"}},
            {
                "id": "env:PINECONE_a_b",
                "kind": "env",
                "attrs": {"repository": ".", "name": "PINECONE_a_b"},
            },
        ],
        "edges": [],
    }
    report = evaluate(
        doc, policy_single, all_names=True
    )  # these show no sign of a secret: checked as every name was
    by_name = {i["name"]: i["status"] for i in report["items"]}
    assert by_name["PINECONE_SEMANTIC_SEARCH_EDITOR"] == "compliant"
    assert by_name["PINECONE_BAD"] == "missing-provider"
    assert by_name["PINECONE__DOUBLE"] == "missing-provider"
    assert by_name["1BAD_KEY"] == "missing-provider"
    assert by_name["PINECONE_a_b"] == "missing-provider"

    # Unregistered provider proven via sent-to with default schema
    policy_default = _policy("[naming]\n")
    doc2 = {
        "repositories": ["."],
        "nodes": [
            {
                "id": "env:STRIPE__PROD__BILLING",
                "kind": "env",
                "attrs": {"repository": ".", "name": "STRIPE__PROD__BILLING"},
            },
            {
                "id": "env:STRIPE__TOO__MANY__PARTS__HERE",
                "kind": "env",
                "attrs": {"repository": ".", "name": "STRIPE__TOO__MANY__PARTS__HERE"},
            },
            {
                "id": "env:EXPLICIT_SAME",
                "kind": "env",
                "attrs": {"repository": ".", "name": "EXPLICIT_SAME"},
            },
            {"id": "provider:stripe", "kind": "provider", "attrs": {}},
        ],
        "edges": [
            {"src": "env:STRIPE__PROD__BILLING", "dst": "provider:stripe", "kind": "sent-to"},
            {
                "src": "env:STRIPE__TOO__MANY__PARTS__HERE",
                "dst": "provider:stripe",
                "kind": "sent-to",
            },
        ],
    }
    rep2 = evaluate(doc2, policy_default)
    b2 = {i["name"]: i["status"] for i in rep2["items"]}
    assert b2["STRIPE__PROD__BILLING"] == "compliant"
    assert b2["STRIPE__TOO__MANY__PARTS__HERE"] == "needs-metadata"

    # Explicit rule whose computed target equals the current name -> compliant
    policy_exact = _policy(
        '[naming]\n[naming.keys."STRIPE__PROD__BILLING"]\nprovider = "stripe"\ninstance = "prod"\nrole = "billing"\n'
    )
    rep3 = evaluate(doc2, policy_exact)
    assert {i["name"]: i["status"] for i in rep3["items"]}["STRIPE__PROD__BILLING"] == "compliant"


def test_collisions_fail_closed_across_deploys_closure_reserved_words_and_duplicates():
    policy = _policy(
        """\
[naming]
[naming.keys."K1"]
provider = "pinecone"
instance = "prod"
role = "editor"

[naming.keys."K2"]
provider = "pinecone"
instance = "prod"
role = "editor"

[naming.keys."K_RESERVED"]
provider = "github"
instance = "prod"
role = "token"

[naming.keys."K_EXISTS_IN_DEPLOY"]
provider = "openai"
instance = "prod"
role = "chat"

[naming.keys."K_WORD_IN_CODE"]
provider = "anthropic"
instance = "prod"
role = "agent"

[naming.keys."K_SELF"]
provider = "stripe"
instance = "prod"
role = "billing"
"""
    )
    doc = {
        "repositories": ["deploy", "app"],
        "stated": {"deploys": [{"directory": "deploy/k8s", "code": "app"}, "ignored"]},
        "nodes": [
            {"id": "env:app:K1", "kind": "env", "attrs": {"repository": "app", "name": "K1"}},
            {"id": "env:app:K2", "kind": "env", "attrs": {"repository": "app", "name": "K2"}},
            {
                "id": "env:app:K_RESERVED",
                "kind": "env",
                "attrs": {"repository": "app", "name": "K_RESERVED"},
            },
            {
                "id": "env:app:K_EXISTS_IN_DEPLOY",
                "kind": "env",
                "attrs": {"repository": "app", "name": "K_EXISTS_IN_DEPLOY"},
            },
            {
                "id": "env:app:K_WORD_IN_CODE",
                "kind": "env",
                "attrs": {"repository": "app", "name": "K_WORD_IN_CODE"},
            },
            {
                "id": "env:deploy:OPENAI__PROD__CHAT",
                "kind": "env",
                "attrs": {"repository": "deploy", "name": "OPENAI__PROD__CHAT"},
            },
            {"id": "file:deploy/x.yaml", "kind": "file", "attrs": {"repository": "deploy"}},
        ],
        "edges": [
            {
                "src": "file:deploy/x.yaml",
                "dst": "aws-sm:x",
                "kind": "mentions",
                "name": "EXTRA_BOUND",
            },
        ],
    }
    report = evaluate(doc, policy, extra_words={"app": {"anthropic__prod__agent"}})
    by_name = {item["name"]: item for item in report["items"]}

    assert by_name["K1"]["status"] == "collision" and "another rename" in by_name["K1"]["detail"]
    assert by_name["K2"]["status"] == "collision" and "another rename" in by_name["K2"]["detail"]
    assert (
        by_name["K_RESERVED"]["status"] == "collision"
        and "reserved" in by_name["K_RESERVED"]["detail"]
    )
    assert (
        by_name["K_EXISTS_IN_DEPLOY"]["status"] == "collision"
        and "already exists" in by_name["K_EXISTS_IN_DEPLOY"]["detail"]
    )
    assert (
        by_name["K_WORD_IN_CODE"]["status"] == "collision"
        and "identifier in code" in by_name["K_WORD_IN_CODE"]["detail"]
    )

    # Filtering by --repository MUST preserve cross-closure collision verdicts
    app_only = evaluate(
        doc, policy, repository="app", extra_words={"app": {"anthropic__prod__agent"}}
    )
    assert all(i["repository"] == "app" for i in app_only["items"])
    assert {i["name"]: i["status"] for i in app_only["items"]}["K1"] == "collision"

    # allow_existing_targets=True (retire mode) skips existing-name collision while still rejecting reserved & duplicates
    report_retire = evaluate(
        doc, policy, extra_words={"app": {"anthropic__prod__agent"}}, allow_existing_targets=True
    )
    by_retire = {item["name"]: item for item in report_retire["items"]}
    assert by_retire["K_EXISTS_IN_DEPLOY"]["status"] == "rename"
    assert by_retire["K_RESERVED"]["status"] == "collision"
    assert by_retire["K1"]["status"] == "collision"


def test_sibling_bound_to_provider_inheritance_for_retire_and_collect_repo_words(tmp_path):
    root = write_tree(
        tmp_path,
        {
            "app.py": "import os\nfrom openai import OpenAI\nOpenAI(api_key=os.environ['OPENAI__PROD__CHAT'])\n",
            "README.md": "ignored by collect_repo_words\n",
            "k8s.yaml": (
                "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      containers:\n      - name: c\n        env:\n"
                "        - name: OLD_OPENAI\n          valueFrom:\n            secretKeyRef:\n              name: s\n              key: k\n"
                "        - name: OPENAI__PROD__CHAT\n          valueFrom:\n            secretKeyRef:\n              name: s\n              key: k\n"
            ),
        },
    )
    (tmp_path / "bin.py").write_bytes(b"\x00\x01\x02")
    doc = scan(root)
    words = collect_repo_words(root)
    assert "openai__prod__chat" in words["."]
    policy = _policy('[naming]\n[naming.keys."OLD_OPENAI"]\ninstance = "prod"\nrole = "chat"\n')
    # OLD_OPENAI has zero code reads, yet inherits `openai` from sibling OPENAI__PROD__CHAT bound to the same K8s Secret key!
    rep = evaluate(doc, policy, allow_existing_targets=True, include_bound_only=True)
    by_name = {i["name"]: i for i in rep["items"]}
    assert by_name["OLD_OPENAI"]["provider"] == "openai"
    assert by_name["OLD_OPENAI"]["target"] == "OPENAI__PROD__CHAT"
    assert by_name["OPENAI__PROD__CHAT"]["status"] == "compliant"


def test_closure_for_single_dot_repo_deploy_and_ambiguous_hosts(tmp_path):
    doc = {
        "repositories": ["."],
        "stated": {
            "deploys": [
                {"directory": "k8s", "code": "."},
                {"directory": "ghost", "code": "missing"},
            ]
        },
        "nodes": [
            {
                "id": "env:DBX_MULTI",
                "kind": "env",
                "attrs": {"repository": ".", "name": "DBX_MULTI"},
            },
            {
                "id": "env:SIBLING_NO_SENT",
                "kind": "env",
                "attrs": {"repository": ".", "name": "SIBLING_NO_SENT"},
            },
            {
                "id": "env:SIBLING_WITH_SENT",
                "kind": "env",
                "attrs": {"repository": ".", "name": "SIBLING_WITH_SENT"},
            },
            {
                "id": "env:SIBLING_UNSENT_ONLY",
                "kind": "env",
                "attrs": {"repository": ".", "name": "SIBLING_UNSENT_ONLY"},
            },
            {"id": "env:WITH_OPT", "kind": "env", "attrs": {"repository": ".", "name": "WITH_OPT"}},
            {"id": "provider:databricks", "kind": "provider", "attrs": {}},
            {"id": "endpoint:unknown", "kind": "endpoint", "attrs": {}},
            {"id": "workload:k8s", "kind": "workload", "attrs": {"unit": "."}},
            {"id": "aws-sm:shared", "kind": "aws-secretsmanager", "attrs": {}},
            {"id": "aws-sm:orphan", "kind": "aws-secretsmanager", "attrs": {}},
        ],
        "edges": [
            {"src": "env:DBX_MULTI", "dst": "provider:databricks", "kind": "sent-to"},
            {"src": "env:DBX_MULTI", "dst": "endpoint:unknown", "kind": "sent-to"},
            {
                "src": "env:DBX_MULTI",
                "dst": "databricks:[adb-111.1.azuredatabricks.net]s/k",
                "kind": "bound-to",
            },
            {
                "src": "env:DBX_MULTI",
                "dst": "databricks:[adb-222.2.azuredatabricks.net]s/k",
                "kind": "bound-to",
            },
            {"src": "env:SIBLING_WITH_SENT", "dst": "provider:databricks", "kind": "sent-to"},
            {"src": "env:SIBLING_WITH_SENT", "dst": "aws-sm:shared", "kind": "bound-to"},
            {"src": "env:SIBLING_NO_SENT", "dst": "aws-sm:shared", "kind": "bound-to"},
            {"src": "env:SIBLING_UNSENT_ONLY", "dst": "aws-sm:orphan", "kind": "bound-to"},
            {
                "src": "workload:k8s",
                "dst": "databricks:[adb-111.1.azuredatabricks.net]s/k",
                "kind": "env",
                "name": "BOUND_DBX",
            },
        ],
    }
    policy = _policy(
        "[naming]\n"
        '[naming.schemas.databricks]\nsegments = ["provider", "workspace", "role"]\noptional = ["sub_category"]\n'
        '[naming.instances.databricks]\n"adb-111.1.azuredatabricks.net" = "A"\n"adb-222.2.azuredatabricks.net" = "B"\n'
        '[naming.keys."DBX_MULTI"]\nrole = "admin"\n'
        '[naming.keys."WITH_OPT"]\nprovider = "databricks"\nworkspace = "A"\nrole = "admin"\nsub_category = "nightly"\n'
        '[naming.keys."BOUND_DBX"]\nprovider = "databricks"\nrole = "reader"\n'
    )
    rep = evaluate(doc, policy, include_bound_only=True)
    by_name = {i["name"]: i for i in rep["items"]}
    # Two different workspaces linked -> never guess which workspace!
    assert by_name["DBX_MULTI"]["status"] == "needs-metadata"
    assert by_name["DBX_MULTI"]["missing_fields"] == ["workspace"]
    # Sibling env node inherits provider from shared bound-to target
    assert by_name["SIBLING_NO_SENT"]["provider"] == "databricks"
    assert by_name["SIBLING_UNSENT_ONLY"]["status"] == "missing-provider"
    # Optional sub_category normalized into segments
    assert by_name["WITH_OPT"]["target"] == "DATABRICKS__A__ADMIN__NIGHTLY"
    assert by_name["WITH_OPT"]["segments"]["sub_category"] == "NIGHTLY"
    # Bound-only Databricks edge infers workspace A from databricks:[host] target
    assert by_name["BOUND_DBX"]["target"] == "DATABRICKS__A__READER"

    # Large/unreadable file skipped cleanly by collect_repo_words
    (tmp_path / "huge.py").write_bytes(b"a" * (3 * 1024 * 1024))
    assert collect_repo_words(str(tmp_path)) == {}


def test_only_a_name_that_holds_a_secret_is_checked_and_a_name_alone_proves_nothing(
    tmp_path, capsys
):
    """A store binding or a credential's place proves a secret; a name that only says key is `not-proven`; the rest are
    not checked, and a literal shaped as configuration (a number, an email address, ...) rules a key-named name out."""

    tree = {
        "app.py": (
            "import os\nfrom pinecone import Pinecone\n"
            "Pinecone(api_key=os.environ['VECTOR_STORE_PC'])\n"  # sent where a credential goes
            "os.environ['ADMIN_API_KEY']\n"  # says key, nothing proves it
            "os.environ['CACHE_KEY']\n"  # says key, and its only value is a number: configuration
            "os.environ['PAGE_SIZE']\n"  # nothing at all
            "os.environ['DB_URL']\n"  # bound to a store below
        ),
        "Dockerfile": "FROM x\nENV CACHE_KEY=3600\n",
        "pod.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n    - name: c\n      env:\n        - name: DB_URL\n          valueFrom:\n            secretKeyRef:\n              name: db\n              key: url\n",
    }
    root = write_tree(tmp_path / "t", tree)
    document = __import__("keylineage.scan", fromlist=["scan"]).scan(root)
    report = evaluate(document, _policy())
    by_name = {i["name"]: i["status"] for i in report["items"]}
    assert (
        set(by_name) == {"VECTOR_STORE_PC", "ADMIN_API_KEY", "DB_URL"}
        and by_name["ADMIN_API_KEY"] == "not-proven"
    )
    assert {i["name"]: i["why"].split(" ", 1)[0] for i in report["not_checked"]} == {
        "CACHE_KEY": "every",
        "PAGE_SIZE": "no",
    }
    assert {i["name"] for i in evaluate(document, _policy(), all_names=True)["items"]} == {
        "VECTOR_STORE_PC",
        "ADMIN_API_KEY",
        "CACHE_KEY",
        "PAGE_SIZE",
        "DB_URL",
    }
    policy = tmp_path / "naming.toml"
    policy.write_text('[naming]\n[naming.keys."ADMIN_API_KEY"]\nprovider = "pinecone"\n')
    assert main(["naming", "check", root, "--policy", str(policy)]) == 0
    text = capsys.readouterr().out
    assert (
        "not checked (2): nothing shows they hold a secret; --all-names checks them too\n  CACHE_KEY\n  PAGE_SIZE\n"
        in text
    )
    assert "not-proven" not in text  # listed in [naming.keys]: you say it holds a secret
    assert main(["naming", "check", root, "--policy", str(policy), "--all-names"]) == 0
    assert "not checked" not in capsys.readouterr().out


def test_an_mcp_server_s_env_or_url_proves_no_secret_and_its_key_header_does():

    assert not _credential({"attrs": {"through": "mcp env LOG_LEVEL"}}) and not _credential(
        {"attrs": {"through": "mcp url"}}
    )
    assert _credential({"attrs": {"through": "mcp headers Authorization"}}) and _credential(
        {"attrs": {"through": "Pinecone(api_key"}}
    )
    assert not _credential({"attrs": {"through": "mcp headers X-Trace"}})
    document = {
        "nodes": [
            {"id": "env:A", "kind": "env"},
            {"id": "env:B", "kind": "env"},
            {"id": "k8s-secret:x", "kind": "k8s-secret"},
            {"id": "provider:p", "kind": "provider"},
            {"id": "cm:x", "kind": "config"},
        ],
        "edges": [
            {
                "src": "env:A",
                "dst": "provider:p",
                "kind": "sent-to",
                "attrs": {"through": "x(api_key"},
            },
            {"src": "env:A", "dst": "k8s-secret:x", "kind": "bound-to"},
            {
                "src": "env:A",
                "dst": "provider:p",
                "kind": "sent-to",
                "attrs": {"through": "y(api_key"},
            },
            {"src": "env:B", "dst": "cm:x", "kind": "bound-to"},
            {
                "src": "env:B",
                "dst": "provider:p",
                "kind": "sent-to",
                "attrs": {"through": "mcp env LOG_LEVEL"},
            },
            # A literal shaped as configuration in one place and not in another rules nothing out.
            {
                "src": "env:B",
                "dst": "file:a",
                "kind": "set-in",
                "attrs": {"how": "literal", "shape": "number"},
            },
            {"src": "env:B", "dst": "file:b", "kind": "set-in", "attrs": {"how": "literal"}},
            {
                "src": "env:C",
                "dst": "file:a",
                "kind": "set-in",
                "attrs": {"how": "literal", "shape": "number"},
            },
            {"src": "env:C", "dst": "file:b", "kind": "set-in", "attrs": {"how": "handed-in"}},
            "not an edge",
        ],
    }
    assert secret_proof(document) == ({"env:A": "bound"}, {"env:C"})


def test_a_name_only_a_binding_names_is_proven_and_not_checked_names_are_of_the_repository_asked():
    document = {
        "repositories": ["a", "b"],
        "nodes": [
            {"id": "workload:w", "kind": "workload", "attrs": {"unit": "a"}},
            {"id": "k8s-secret:a:db", "kind": "k8s-secret", "attrs": {"unit": "a"}},
            {
                "id": "env:a:PAGE_SIZE",
                "kind": "env",
                "attrs": {"repository": "a", "name": "PAGE_SIZE"},
            },
            {"id": "env:b:RELEASE", "kind": "env", "attrs": {"repository": "b", "name": "RELEASE"}},
        ],
        "edges": [{"src": "workload:w", "dst": "k8s-secret:a:db", "kind": "env", "name": "DB_URL"}],
    }
    report = evaluate(document, _policy(), include_bound_only=True)
    # Bound to a Secret, and named by nothing else: proven, and checked as any secret is.
    assert [(i["name"], i["status"]) for i in report["items"]] == [
        ("DB_URL", "missing-provider")
    ] and report["not_checked"][0]["name"] == "PAGE_SIZE"
    assert [i["name"] for i in evaluate(document, _policy(), "a")["not_checked"]] == ["PAGE_SIZE"]


def test_a_recipe_s_provider_is_known_only_under_the_separator_the_recipes_take():
    # `rotate plan` names keys OPENAI__...__V<n> and refuses a policy of one underscore: there, OPENAI_API_KEY is a
    # name like any other, and a name proven to go to Azure OpenAI lacks metadata, not a provider of its own.
    document = {
        "repositories": ["app"],
        "nodes": [
            {"id": f"env:app:{name}", "kind": "env", "attrs": {"repository": "app", "name": name}}
            for name in (
                "OPENAI_API_KEY",
                "OPENAI_API_TOKEN_X",
                "PINECONE_API_KEY",
                "OPENAI__AZ__CHAT",
            )
        ]
        + [{"id": "provider:azure-openai", "kind": "provider", "attrs": {}}],
        "edges": [
            {"src": f"env:app:{name}", "dst": "provider:azure-openai", "kind": "sent-to"}
            for name in ("OPENAI_API_TOKEN_X", "OPENAI__AZ__CHAT")
        ],
    }
    single = {i["name"]: i["status"] for i in evaluate(document, load_policy_bytes(b'[naming]\nseparator = "_"\n'))["items"]}  # fmt: skip
    assert single["OPENAI_API_KEY"] == "not-proven" and single["PINECONE_API_KEY"] == "not-proven"
    assert single["OPENAI_API_TOKEN_X"] == "needs-metadata"
    # Under `__`, a name led by OPENAI is a recipe's provider's, and one proven to go elsewhere is the wrong one.
    double = {
        i["name"]: i["status"]
        for i in evaluate(document, load_policy_bytes(b"[naming]\n"))["items"]
    }
    assert double["OPENAI__AZ__CHAT"] == "wrong-provider"


def test_a_provider_the_policy_does_not_know_is_taken_from_what_the_graph_proves():
    bare = load_policy_bytes(b"[naming]\n")
    # No recipe names keys after Stripe, and this policy declares none: only the proof makes the name compliant.
    assert _parse_compliant(bare, "STRIPE__PROD__WEBHOOK", "") is None
    assert _parse_compliant(bare, "STRIPE__PROD__WEBHOOK", "stripe")[0] == "stripe"
    assert _parse_compliant(bare, "STRIPE__PROD__WEBHOOK", "openai") is None


def test_derive_default_policy_handles_proven_wrong_provider_multirepo_edge_names_and_empty():
    # Empty / no proven providers returns bare default_policy()
    empty_doc = {
        "repositories": ["."],
        "nodes": [
            {
                "id": "env:.:ADMIN_API_KEY",
                "kind": "env",
                "attrs": {"repository": ".", "name": "ADMIN_API_KEY"},
            },
            {"id": "aws-sm:prod/admin", "kind": "aws-secretsmanager", "attrs": {}},
        ],
        "edges": [
            {"src": "env:.:ADMIN_API_KEY", "dst": "aws-sm:prod/admin", "kind": "bound-to"},
        ],
    }
    assert derive_default_policy(empty_doc) == default_policy()

    # Covers single-repo, multi-repo, non-alnum repo fallback, provider-only name, digit-leading role,
    # provider token in middle of name, wrong-provider segment preservation, and already-compliant keys.
    doc = {
        "repositories": [".", "github.com/acme/search-api", "---"],
        "nodes": [
            {
                "id": "env:.:OPENAI_API_KEY",
                "kind": "env",
                "attrs": {"repository": ".", "name": "OPENAI_API_KEY"},
            },
            {
                "id": "env:.:OPENAI__PROD__SEARCH",
                "kind": "env",
                "attrs": {"repository": ".", "name": "OPENAI__PROD__SEARCH"},
            },
            {"id": "env:.:OPENAI", "kind": "env", "attrs": {"repository": ".", "name": "OPENAI"}},
            {
                "id": "env:.:OPENAI_2ND_KEY",
                "kind": "env",
                "attrs": {"repository": ".", "name": "OPENAI_2ND_KEY"},
            },
            {
                "id": "env:.:RAG_TWILIO_TOKEN",
                "kind": "env",
                "attrs": {"repository": ".", "name": "RAG_TWILIO_TOKEN"},
            },
            {
                "id": "env:.:OPENAI__PROD__CHAT",
                "kind": "env",
                "attrs": {"repository": ".", "name": "OPENAI__PROD__CHAT"},
            },
            {
                "id": "env:github.com/acme/search-api:AZURE_OPENAI_KEY",
                "kind": "env",
                "attrs": {"repository": "github.com/acme/search-api", "name": "AZURE_OPENAI_KEY"},
            },
            {
                "id": "env:---:STRIPE_SECRET",
                "kind": "env",
                "attrs": {"repository": "---", "name": "STRIPE_SECRET"},
            },
            {
                "id": "env:.:ADMIN_API_KEY",
                "kind": "env",
                "attrs": {"repository": ".", "name": "ADMIN_API_KEY"},
            },
            {"id": "aws-sm:prod/admin", "kind": "aws-secretsmanager", "attrs": {}},
            {"id": "provider:openai", "kind": "provider", "attrs": {}},
            {"id": "provider:azure-openai", "kind": "provider", "attrs": {}},
            {"id": "provider:twilio", "kind": "provider", "attrs": {}},
            {"id": "provider:stripe", "kind": "provider", "attrs": {}},
        ],
        "edges": [
            {"src": "env:.:OPENAI_API_KEY", "dst": "provider:openai", "kind": "sent-to"},
            {"src": "env:.:OPENAI__PROD__SEARCH", "dst": "provider:openai", "kind": "sent-to"},
            {"src": "env:.:OPENAI", "dst": "provider:openai", "kind": "sent-to"},
            {"src": "env:.:OPENAI_2ND_KEY", "dst": "provider:openai", "kind": "sent-to"},
            {"src": "env:.:RAG_TWILIO_TOKEN", "dst": "provider:twilio", "kind": "sent-to"},
            {"src": "env:.:OPENAI__PROD__CHAT", "dst": "provider:azure-openai", "kind": "sent-to"},
            {
                "src": "env:github.com/acme/search-api:AZURE_OPENAI_KEY",
                "dst": "provider:azure-openai",
                "kind": "sent-to",
            },
            {"src": "env:---:STRIPE_SECRET", "dst": "provider:stripe", "kind": "sent-to"},
            {"src": "env:.:ADMIN_API_KEY", "dst": "aws-sm:prod/admin", "kind": "bound-to"},
        ],
    }
    derived = derive_default_policy(doc)
    assert derived.raw_toml.startswith(DERIVED_POLICY_HEADER)
    report = evaluate(doc, derived)
    by_name = {(i["repository"], i["name"]): (i["status"], i["target"]) for i in report["items"]}
    assert by_name[(".", "OPENAI_API_KEY")] == ("rename", "OPENAI__DEFAULT__API_KEY")
    assert by_name[(".", "OPENAI__PROD__SEARCH")] == ("compliant", "OPENAI__PROD__SEARCH")
    assert by_name[(".", "OPENAI")] == ("rename", "OPENAI__DEFAULT__KEY")
    assert by_name[(".", "OPENAI_2ND_KEY")] == ("rename", "OPENAI__DEFAULT__KEY_2ND_KEY")
    assert by_name[(".", "RAG_TWILIO_TOKEN")] == ("rename", "TWILIO__DEFAULT__RAG_TOKEN")
    assert by_name[(".", "OPENAI__PROD__CHAT")] == ("rename", "AZURE_OPENAI__PROD__CHAT")
    assert by_name[("github.com/acme/search-api", "AZURE_OPENAI_KEY")] == (
        "rename",
        "AZURE_OPENAI__SEARCH_API__KEY",
    )
    assert by_name[("---", "STRIPE_SECRET")] == ("rename", "STRIPE__DEFAULT__SECRET")
    assert by_name[(".", "ADMIN_API_KEY")][0] == "missing-provider"


def _env(repo: str, name: str, provider: str = "") -> tuple[list[dict], list[dict]]:
    node = {"id": f"env:{repo}:{name}", "kind": "env", "attrs": {"repository": repo, "name": name}}
    edges = (
        [{"src": node["id"], "dst": f"provider:{provider}", "kind": "sent-to"}] if provider else []
    )
    return [node], edges


def test_a_derived_rule_is_its_own_repositorys_and_keeps_the_sub_category():
    # The rule for `.`'s key was keyed by the bare name, so it named a nested repository's key that
    # nothing proves (keylineage#86, item 6); a wrong-provider name lost its sub-category (item 9).
    nodes, edges = [], []
    for repo, name, provider in (
        (".", "OPENAI_API_KEY", "openai"),
        ("tools/mock", "OPENAI_API_KEY", ""),
        (".", "OPENAI__PROD__CHAT__V2", "anthropic"),
    ):
        n, e = _env(repo, name, provider)
        nodes += n
        edges += e
    doc = {"repositories": [".", "tools/mock"], "nodes": nodes, "edges": edges}
    derived = derive_default_policy(doc)
    assert '[naming.keys.".:OPENAI_API_KEY"]' in derived.raw_toml
    by_key = {
        (i["repository"], i["name"]): i for i in evaluate(doc, derived, all_names=True)["items"]
    }
    assert by_key[(".", "OPENAI_API_KEY")]["target"] == "OPENAI__DEFAULT__API_KEY"
    assert by_key[("tools/mock", "OPENAI_API_KEY")]["status"] == "missing-provider"
    assert by_key[(".", "OPENAI__PROD__CHAT__V2")]["target"] == "ANTHROPIC__PROD__CHAT__V2"


def test_a_derived_policy_writes_any_repository_path_as_toml_reads_it():
    # json.dumps wrote `svc-🚀` as a surrogate pair, which TOML refuses (keylineage#86, item 7).
    for repo in ("svc-🚀", 'odd "q" \\ \x7f\x01', ""):
        nodes, edges = _env(repo, "OPENAI_API_KEY", "openai")
        derived = derive_default_policy({"repositories": [repo], "nodes": nodes, "edges": edges})
        assert derived.key_rule(repo, "OPENAI_API_KEY") is not None
        if repo == "svc-🚀":
            assert '[naming.keys."svc-🚀:OPENAI_API_KEY"]' in derived.raw_toml


PINE_CONSUMER = (
    "import os\n"
    "from pinecone import Pinecone\n"
    "\n"
    "client = Pinecone(api_key=os.environ['VECTOR_STORE_PC'])\n"
)


def test_a_workspace_file_is_read_in_the_tree_s_place(tmp_path, capsys):
    """`naming check` takes a workspace file, as `audit` does: the tree its `root` names, with its inputs."""
    root = write_tree(tmp_path / "repo", {"app.py": PINE_CONSUMER})
    policy = tmp_path / "naming.toml"
    policy.write_text(POLICY_TOML)
    path = tmp_path / "keylineage.toml"
    path.write_text('keylineage = "workspace"\nversion = 1\nroot = "repo"\n')

    assert main(["naming", "check", root, "--policy", str(policy)]) == 0
    by_flags = capsys.readouterr()
    assert main(["naming", "check", str(path), "--policy", str(policy)]) == 0
    by_file = capsys.readouterr()

    assert by_file == by_flags
    assert "VECTOR_STORE_PC -> PINECONE__SEMANTIC_SEARCH__PROJECT_EDITOR" in by_file.out


def test_a_workspace_of_several_roots_is_checked_as_one_tree(tmp_path, capsys):
    """Every root is read under its `as`, and the words of the last root's code block a rename in it."""
    policy = tmp_path / "naming.toml"
    policy.write_text(POLICY_TOML)
    write_tree(tmp_path / "api", {"app.py": "import os\nos.environ['API_KEY']\n"})
    write_tree(
        tmp_path / "web",
        {
            "app.py": (
                "PINECONE__SEMANTIC_SEARCH__PROJECT_EDITOR = os.environ['VECTOR_STORE_PC']\n"
                + PINE_CONSUMER
            )
        },
    )
    path = tmp_path / "keylineage.toml"
    path.write_text(
        'keylineage = "workspace"\nversion = 1\n'
        '[[roots]]\npath = "api"\nas = "github.com/acme/api"\n'
        '[[roots]]\npath = "web"\nas = "github.com/acme/web"\n'
    )

    assert main(["naming", "check", str(path), "--policy", str(policy)]) == 0
    out = capsys.readouterr().out

    assert "github.com/acme/api:API_KEY" in out  # the first root is read too
    assert "github.com/acme/web:VECTOR_STORE_PC -> PINECONE__SEMANTIC_SEARCH__PROJECT_EDITOR" in out
    assert "already appears as an identifier in code" in out


def test_a_source_that_is_no_graph_says_the_file_is_not_json(tmp_path, capsys):
    """A source that is neither a directory nor a workspace file is read as a graph: say what it is not."""
    notes = tmp_path / "notes.txt"
    notes.write_text("the naming report\n")

    assert main(["naming", "check", str(notes)]) == 1
    err = capsys.readouterr().err
    assert "notes.txt is not JSON" in err
