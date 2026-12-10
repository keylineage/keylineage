"""Tests for the Azure Entra ID live probe (`azure_entra_probe.py`) and its graph linking."""

from __future__ import annotations

import json
from datetime import UTC, datetime

from conftest import write_tree

from keylineage import probes
from keylineage.audit import audit
from keylineage.azure_entra_probe import KIND, load, probe_azure_entra, summary
from keylineage.scan import scan

SUB_ID = "11111111-1111-1111-1111-111111111111"
TENANT_ID = "22222222-2222-2222-2222-222222222222"
APP_1 = "33333333-3333-3333-3333-333333333333"
OBJ_1 = "44444444-4444-4444-4444-444444444444"
SP_1 = "55555555-5555-5555-5555-555555555555"
KEY_1 = "66666666-6666-6666-6666-666666666666"
APP_2 = "77777777-7777-7777-7777-777777777777"
OBJ_2 = "88888888-8888-8888-8888-888888888888"
SP_2 = "99999999-9999-9999-9999-999999999999"
GRAPH_APP = "00000003-0000-0000-c000-000000000000"
APP_RW_ALL = "1bfefb4e-e0b5-418b-a88f-73c46d2cc8e9"


def _now() -> datetime:
    return datetime(2026, 12, 9, 18, 0, tzinfo=UTC)


def _runner(
    *,
    cloud: str = "AzureCloud",
    apps: list[dict] | None = None,
    throttle_on_sp: str = "",
):
    calls: list[tuple[str, ...]] = []
    app_list = (
        apps
        if apps is not None
        else [
            {
                "appId": APP_1,
                "id": OBJ_1,
                "displayName": "billing-api",
                "signInAudience": "AzureADMyOrg",
                "passwordCredentials": [
                    {
                        "keyId": KEY_1,
                        "displayName": "prod-2026",
                        "endDateTime": "2027-06-01T00:00:00Z",
                        "hint": "DO_NOT_STORE_HINT",
                        "secretText": "DO_NOT_STORE_SECRET",
                    }
                ],
                "requiredResourceAccess": [
                    {
                        "resourceAppId": GRAPH_APP,
                        "resourceAccess": [{"id": APP_RW_ALL, "type": "Role"}],
                    }
                ],
            }
        ]
    )

    def run(command: tuple[str, ...]) -> tuple[int, bytes, str]:
        calls.append(command)
        head = command[:4]
        if head[:3] == ("az", "account", "show"):
            return (
                0,
                json.dumps(
                    {
                        "id": SUB_ID,
                        "tenantId": TENANT_ID,
                        "user": "ops@example.com",
                        "cloudName": cloud,
                    }
                ).encode(),
                "",
            )
        if head == ("az", "ad", "app", "list"):
            return 0, json.dumps(app_list).encode(), ""
        if head == ("az", "ad", "sp", "show"):
            target = command[command.index("--id") + 1]
            if throttle_on_sp and target == throttle_on_sp:
                return 1, b"", "TooManyRequests (429): slow down"
            sp_id = SP_1 if target == APP_1 else SP_2
            return 0, json.dumps({"id": sp_id, "appId": target}).encode(), ""
        if head[:2] == ("az", "rest"):
            return (
                0,
                json.dumps(
                    [
                        {
                            "appRoleId": APP_RW_ALL,
                            "resourceDisplayName": "Microsoft Graph",
                            "resourceId": GRAPH_APP,
                        }
                    ]
                ).encode(),
                "",
            )
        if head == ("az", "role", "assignment", "list"):
            return (
                0,
                json.dumps(
                    [
                        {
                            "roleDefinitionName": "Owner",
                            "scope": f"/subscriptions/{SUB_ID}",
                        },
                        {
                            "roleDefinitionName": "Key Vault Secrets User",
                            "scope": f"/subscriptions/{SUB_ID}/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/prod-kv",
                        },
                    ]
                ).encode(),
                "",
            )
        raise AssertionError(f"unexpected command: {command}")

    return run, calls


def test_probe_azure_entra_lists_permissions_rbac_and_never_stores_secrets(tmp_path):
    run, _ = _runner()
    slept: list[float] = []
    doc = probe_azure_entra(run, _now, slept.append, pause_seconds=0.25)

    assert doc["kind"] == KIND
    assert doc["complete"] is True
    assert doc["tenant"] == TENANT_ID
    assert doc["graph_host"] == "graph.microsoft.com"
    assert len(doc["apps"]) == 1
    app = doc["apps"][0]
    assert app["app_id"] == APP_1
    assert app["sp_id"] == SP_1
    assert app["app_roles"]["outcome"] == "listed"
    assert app["rbac"]["outcome"] == "listed"
    assert slept == [0.25, 0.25, 0.25]

    raw_json = json.dumps(doc)
    assert "DO_NOT_STORE_HINT" not in raw_json
    assert "DO_NOT_STORE_SECRET" not in raw_json

    out = tmp_path / "entra.json"
    out.write_text(raw_json, encoding="utf-8")
    loaded = load(str(out))
    assert loaded["kind"] == KIND
    assert probes.load(str(out))["kind"] == KIND
    text = summary(loaded)
    assert TENANT_ID in text
    assert "billing-api" in text


def test_probe_azure_entra_uses_sovereign_graph_endpoint():
    run, calls = _runner(cloud="AzureUSGovernment")
    doc = probe_azure_entra(run, _now, lambda _: None, pause_seconds=0)
    assert doc["cloud"] == "AzureUSGovernment"
    assert doc["graph_host"] == "graph.microsoft.us"
    rest_calls = [c for c in calls if c[:2] == ("az", "rest")]
    assert len(rest_calls) == 1
    url = rest_calls[0][rest_calls[0].index("--url") + 1]
    assert url == f"https://graph.microsoft.us/v1.0/servicePrincipals/{SP_1}/appRoleAssignments"


def test_probe_azure_entra_stops_on_throttling_and_respects_max_apps():
    two_apps = [
        {"appId": APP_1, "id": OBJ_1, "displayName": "app-1"},
        {"appId": APP_2, "id": OBJ_2, "displayName": "app-2"},
    ]

    run_429, _ = _runner(apps=two_apps, throttle_on_sp=APP_1)
    throttled = probe_azure_entra(run_429, _now, lambda _: None, pause_seconds=0)
    assert throttled["complete"] is False
    assert any("slow down" in p for p in throttled["problems"])
    assert throttled["apps"][1]["app_roles"]["outcome"] == "not-asked"

    run_cap, _ = _runner(apps=two_apps)
    capped = probe_azure_entra(run_cap, _now, lambda _: None, pause_seconds=0, max_apps=1)
    assert capped["complete"] is False
    assert any("max-apps (1)" in p for p in capped["problems"])
    assert capped["apps"][0]["rbac"]["outcome"] == "listed"
    assert capped["apps"][1]["rbac"]["outcome"] == "not-asked"


def test_azure_entra_probe_joins_graph_and_flags_broad_permissions(tmp_path):
    run, _ = _runner()
    probe = probe_azure_entra(run, _now, lambda _: None, pause_seconds=0)
    code = (
        "import os\n"
        "from azure.identity import ClientSecretCredential\n"
        f"cred = ClientSecretCredential('{TENANT_ID}', '{APP_1}', os.environ['AZURE_CLIENT_SECRET'])\n"
        "cred.get_token('https://vault.azure.net/.default')\n"
    )
    document = scan(write_tree(tmp_path / "repo", {"app.py": code}), probes=[probe])
    edges = {(e["src"], e["kind"], e["dst"]) for e in document["edges"]}
    assert (
        f"entra-app:{APP_1}",
        "allows",
        f"azure-permission:rbac:/subscriptions/{SUB_ID}:Owner",
    ) in edges
    assert (
        f"azure-permission:rbac:/subscriptions/{SUB_ID}/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/prod-kv:Key Vault Secrets User",
        "allows",
        "host:prod-kv.vault.azure.net",
    ) in edges
    broad_gaps = [g for g in document["gaps"] if g["kind"] == "entra-broad-permission"]
    assert len(broad_gaps) == 1
    assert "Owner" in broad_gaps[0]["detail"]
    assert "Application.ReadWrite.All" in broad_gaps[0]["detail"]
    report = audit(document)
    assert "broad or privileged permissions (RBAC or Graph) (1)" in report
