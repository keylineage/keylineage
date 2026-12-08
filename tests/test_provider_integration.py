"""Contract tests verifying canonical provider alignment across sinks.toml, providers.toml, copies, copyfind, whouses, audit, and rotation recipes."""

from __future__ import annotations

import pytest
from conftest import write_tree

from keylineage import audit, copies, copyfind, providers, sinks, ui, whouses
from keylineage.rotate import recipes as rotate_recipes
from keylineage.scan import scan

# Documented cross-provider auth fallbacks where a sink reads another provider's canonical env var.
_CROSS_PROVIDER_DEFAULTS = {
    ("databricks", "ARM_CLIENT_SECRET", "azure-entra"),
    ("databricks", "GOOGLE_CREDENTIALS", "gcp"),
    ("azure-openai", "OPENAI_API_KEY", "openai"),
}


def _graph_for_provider(provider_name: str, *, with_operation: bool = True) -> dict:
    """Build a minimal valid graph sending a Vault-backed env var (and an untraced same-name env var) to `provider_name`."""
    store_id = f"vault:[secret]prod/{provider_name}#api_key"
    k8s_id = f"k8s-secret:deploy:default/{provider_name}#key"
    env_traced = "env:svc-a:CREDENTIAL_VALUE"
    env_untraced = "env:svc-b:CREDENTIAL_VALUE"
    route_id = "route:svc-a:POST:/run"
    prov_id = f"provider:{provider_name}"
    op_id = f"operation:{provider_name}:execute"
    sink_target = op_id if with_operation else prov_id
    nodes = [
        {
            "id": store_id,
            "kind": "vault",
            "attrs": {"mount": "secret", "path": f"prod/{provider_name}", "field": "api_key"},
        },
        {"id": k8s_id, "kind": "k8s-secret", "attrs": {"name": provider_name, "key": "key"}},
        {
            "id": env_traced,
            "kind": "env",
            "attrs": {"name": "CREDENTIAL_VALUE", "repository": "svc-a"},
        },
        {
            "id": env_untraced,
            "kind": "env",
            "attrs": {"name": "CREDENTIAL_VALUE", "repository": "svc-b"},
        },
        {
            "id": route_id,
            "kind": "route",
            "attrs": {"method": "POST", "path": "/run", "repository": "svc-a"},
        },
        {"id": prov_id, "kind": "provider", "attrs": {"name": provider_name}},
    ]
    edges = [
        {
            "src": k8s_id,
            "dst": store_id,
            "kind": "synced-from",
            "name": "",
            "attrs": {},
            "evidence": [
                {"file": "svc-a/es.yaml", "line": 1, "reader": "k8s.es", "text": store_id}
            ],
        },
        {
            "src": env_traced,
            "dst": k8s_id,
            "kind": "bound-to",
            "name": "",
            "attrs": {},
            "evidence": [
                {
                    "file": "svc-a/deploy.yaml",
                    "line": 2,
                    "reader": "k8s.env",
                    "text": "CREDENTIAL_VALUE",
                }
            ],
        },
        {
            "src": env_traced,
            "dst": sink_target,
            "kind": "sent-to",
            "name": "",
            "attrs": {"through": f"{provider_name}(key"},
            "evidence": [
                {
                    "file": "svc-a/app.py",
                    "line": 10,
                    "reader": "python.key-sent",
                    "text": sink_target,
                }
            ],
        },
        {
            "src": env_untraced,
            "dst": sink_target,
            "kind": "sent-to",
            "name": "",
            "attrs": {"through": f"{provider_name}(key"},
            "evidence": [
                {
                    "file": "svc-b/app.py",
                    "line": 12,
                    "reader": "python.key-sent",
                    "text": sink_target,
                }
            ],
        },
        {
            "src": route_id,
            "dst": sink_target,
            "kind": "calls",
            "name": "",
            "attrs": {"how": "handler", "key": env_traced},
            "evidence": [
                {"file": "svc-a/app.py", "line": 10, "reader": "python.route", "text": sink_target}
            ],
        },
    ]
    if with_operation:
        nodes.append(
            {
                "id": op_id,
                "kind": "operation",
                "attrs": {"provider": provider_name, "call": "execute"},
            }
        )
        edges.append(
            {
                "src": op_id,
                "dst": prov_id,
                "kind": "on",
                "name": "",
                "attrs": {},
                "evidence": [
                    {"file": "svc-a/app.py", "line": 10, "reader": "python.key-sent", "text": op_id}
                ],
            }
        )
    return {
        "schema": "1.1",
        "repositories": ["svc-a", "svc-b"],
        "nodes": nodes,
        "edges": edges,
        "gaps": [
            {
                "kind": "no-binding-read",
                "node": env_untraced,
                "repository": "svc-b",
                "detail": "Read by code, and bound by nothing read",
            }
        ],
        "unresolved": [],
        "notes": [],
        "probes": [],
        "stated": {},
    }


def test_providers_toml_and_sinks_toml_have_zero_provider_alias_splits() -> None:
    pt = providers.catalog()
    pt_providers = {entry.provider for entry in pt.values() if entry.provider}
    # Legacy alias names must not reappear and split lineage against sinks.toml.
    assert "google" not in pt_providers
    assert "google-cloud" not in pt_providers
    assert pt["GEMINI_API_KEY"].provider == "google-genai"
    assert pt["GOOGLE_API_KEY"].provider == "google-genai"
    assert pt["GOOGLE_GENAI_ACCESS_TOKEN"].provider == "google-genai"
    assert pt["GOOGLE_GENAI_API_KEY"].provider == "google-genai"
    assert pt["GOOGLE_APPLICATION_CREDENTIALS"].provider == "gcp"
    assert pt["GOOGLE_CREDENTIALS"].provider == "gcp"
    assert pt["STORAGE_DISABLE_DIRECTPATH_BOUND_TOKEN"].provider == "gcp"

    # Every default env var in sinks.toml that appears in providers.toml must share the canonical provider
    # unless explicitly listed as a cross-provider auth fallback.
    for sink in sinks.catalog():
        for default in sink.defaults:
            entry = pt.get(default.env)
            if entry is None:
                continue
            if entry.provider != sink.provider:
                assert (sink.provider, default.env, entry.provider) in _CROSS_PROVIDER_DEFAULTS, (
                    f"provider alias split for {default.env}: sinks.toml={sink.provider!r} vs providers.toml={entry.provider!r}"
                )


def test_ui_by_provider_and_recipe_options_are_bijective_and_valid() -> None:
    # Every store-writing recipe in RECIPE_OPTIONS is reachable via BY_PROVIDER, and every mapped recipe exists.
    assert set(ui.BY_PROVIDER.values()) == set(ui.RECIPE_OPTIONS)
    assert set(ui.BY_PROVIDER.values()) <= set(rotate_recipes.RECIPES)
    # Every provider key in BY_PROVIDER is a valid canonical provider slug known to sinks.toml or providers.toml.
    known_providers = {s.provider for s in sinks.catalog()} | {
        e.provider for e in providers.catalog().values() if e.provider
    }
    assert set(ui.BY_PROVIDER) <= known_providers
    assert ui.BY_PROVIDER["aws"] == "aws-iam-key"
    assert ui.BY_PROVIDER["azure-entra"] == "azure-app-secret"
    assert ui.BY_PROVIDER["azure-storage"] == "azure-storage-key"
    assert ui.BY_PROVIDER["gcp"] == "gcp-service-account-key"


@pytest.mark.parametrize("provider_name", sorted({s.provider for s in sinks.catalog()}))
def test_every_sinks_toml_provider_flows_through_downstream_consumers(provider_name: str) -> None:
    assert copyfind.PROVIDER.fullmatch(provider_name)
    for with_operation in (True, False):
        doc = _graph_for_provider(provider_name, with_operation=with_operation)
        store_id = f"vault:[secret]prod/{provider_name}#api_key"

        # 1. copies.Sent
        sent = copies.Sent(doc)
        assert sent.providers([store_id]) == [provider_name]

        # 2. copyfind.candidates
        cands = copyfind.candidates(doc, provider=provider_name)
        assert len(cands) == 1
        assert cands[0].entry == f"vault:[secret]prod/{provider_name}"
        assert f"sent to {provider_name}" in cands[0].why

        # 3. whouses.who_uses (including same_name collapse to provider:<name>)
        wu = whouses.who_uses(doc, store_id)
        assert wu["uses"]
        rows = [row for group in wu["uses"] for row in group["rows"]]
        expected_target = (
            f"operation:{provider_name}:execute" if with_operation else f"provider:{provider_name}"
        )
        assert any(r["what"] == "sent to" and r["node"] == expected_target for r in rows)
        assert any(r["what"] == "called by" and r["node"] == "route:svc-a:POST:/run" for r in rows)
        assert any(p["node"] == "env:svc-b:CREDENTIAL_VALUE" for p in wu["possibly"])

        # 4. audit.findings (untraced env sent to sink ranks as "key")
        aud = audit.findings(doc)
        no_bind_sections = [
            sec
            for grp in aud["groups"]
            for sec in grp["sections"]
            if sec["kind"] == "no-binding-read"
        ]
        assert len(no_bind_sections) == 1
        key_rank = next(r for r in no_bind_sections[0]["ranks"] if r["rank"] == "key")
        assert any(item["node"] == "env:svc-b:CREDENTIAL_VALUE" for item in key_rank["items"])

        # 5. ui.rotations
        rots = ui.rotations(doc)
        assert store_id in rots
        entry_rot = rots[store_id]
        assert entry_rot["providers"] == [provider_name]
        if provider_name in ui.BY_PROVIDER:
            recipe = ui.BY_PROVIDER[provider_name]
            assert entry_rot["suggested"] == [recipe]
            assert list(entry_rot["commands"]) == [recipe]
        else:
            assert entry_rot["suggested"] == []
            assert entry_rot["commands"] == {}


def test_scanned_cloud_and_db_sinks_match_expected_rotation_recipes(tmp_path) -> None:
    files = {
        "job.json": (
            '{"env": {\n'
            '  "AWS_SECRET": "{{secrets/infra/aws}}",\n'
            '  "AZ_BLOB_CONN": "{{secrets/infra/azblob}}",\n'
            '  "GCP_CREDS": "{{secrets/infra/gcp}}",\n'
            '  "MONGO_URI": "{{secrets/infra/mongo}}"\n'
            "}}\n"
        ),
        "app.py": (
            "import os\n"
            "import boto3\n"
            "from azure.storage.blob import BlobServiceClient\n"
            "from google.cloud import storage\n"
            "from pymongo import MongoClient\n"
            's3 = boto3.client("s3", aws_secret_access_key=os.environ["AWS_SECRET"])\n'
            'blob = BlobServiceClient.from_connection_string(os.environ["AZ_BLOB_CONN"])\n'
            'gcs = storage.Client(credentials=os.environ["GCP_CREDS"])\n'
            'mongo = MongoClient(os.environ["MONGO_URI"])\n'
            'mongo["app"]["users"].find({})\n'
        ),
    }
    doc = scan(write_tree(tmp_path, files))
    rots = ui.rotations(doc)
    assert rots["databricks:infra/aws"]["providers"] == ["aws"]
    assert rots["databricks:infra/aws"]["suggested"] == ["aws-iam-key"]
    assert rots["databricks:infra/azblob"]["providers"] == ["azure-storage"]
    assert rots["databricks:infra/azblob"]["suggested"] == ["azure-storage-key"]
    assert rots["databricks:infra/gcp"]["providers"] == ["gcp"]
    assert rots["databricks:infra/gcp"]["suggested"] == ["gcp-service-account-key"]
    assert rots["databricks:infra/mongo"]["providers"] == ["mongodb"]
    assert rots["databricks:infra/mongo"]["suggested"] == []
    assert rots["databricks:infra/mongo"]["commands"] == {}
