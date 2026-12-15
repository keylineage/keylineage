"""Tests for the Azure Entra ID live probe (`azure_entra_probe.py`) and its graph linking."""

from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest
from conftest import write_tree

from keylineage import azure_entra_probe, copies, entra, probes
from keylineage.audit import audit
from keylineage.azure_entra_probe import KIND, load, probe_azure_entra, summary
from keylineage.cli import main
from keylineage.link import _apply_azure_entra
from keylineage.model import Facts, Node
from keylineage.report import summary as report_summary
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


def test_entra_helpers_and_host_provider_cover_all_branches():
    assert entra.parse_scope("") is None
    assert entra.parse_scope("bad scope with spaces") is None
    assert entra.parse_scope("https:///no-host") is None
    assert entra.parse_scope("https://graph.microsoft.com/.default") == (
        "https://graph.microsoft.com/.default",
        "https://graph.microsoft.com",
        "graph.microsoft.com",
    )
    assert entra.parse_scope("api://11111111-1111-1111-1111-111111111111/.default") == (
        "api://11111111-1111-1111-1111-111111111111/.default",
        "api://11111111-1111-1111-1111-111111111111",
        "",
    )
    assert entra.parse_scope(f"{GRAPH_APP}/.default") == (
        f"{GRAPH_APP}/.default",
        "Microsoft Graph",
        "graph.microsoft.com",
    )
    assert entra.parse_scope(f"{APP_1}/.default") == (
        f"{APP_1}/.default",
        f"api://{APP_1}",
        "",
    )
    assert entra.parse_scope("not-a-guid/scope") is None
    assert entra.parse_scope("User.Read") == ("User.Read", "Microsoft Graph", "graph.microsoft.com")
    assert entra.parse_scope("plainword") is None

    assert entra.resolve_graph_role("User.ReadWrite.All") == ("User.ReadWrite.All", True)
    assert entra.resolve_graph_role("Custom.Scope") == ("Custom.Scope", False)
    assert entra.resolve_rbac_role("8e3af657-a8ff-443c-a75c-2fe8c4bcb635") == "Owner"

    assert (
        entra.host_for_arm_scope(
            f"/subscriptions/{SUB_ID}/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/myacct"
        )
        == "myacct.blob.core.windows.net"
    )
    assert (
        entra.host_for_arm_scope(
            f"/subscriptions/{SUB_ID}/resourceGroups/rg/providers/Microsoft.CognitiveServices/accounts/myai"
        )
        == "cognitiveservices.azure.com"
    )
    assert (
        entra.host_for_arm_scope(
            f"/subscriptions/{SUB_ID}/resourceGroups/rg/providers/Microsoft.ServiceBus/namespaces/mysb"
        )
        == "mysb.servicebus.windows.net"
    )
    assert entra.host_for_arm_scope("relative-scope") == ""

    assert entra.is_broad_permission("rbac", "Key Vault Administrator", f"/subscriptions/{SUB_ID}")
    assert not entra.is_broad_permission(
        "rbac",
        "Key Vault Administrator",
        f"/subscriptions/{SUB_ID}/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/kv",
    )
    assert entra.is_broad_permission("keyvault-policy", "all")
    assert entra.is_broad_permission("keyvault-policy", "get, list, set, delete")
    assert not entra.is_broad_permission("keyvault-policy", "get, list")
    assert not entra.is_broad_permission("unknown", "anything")

    assert copies._provider_of_host("login.microsoftonline.com") == "azure-entra"


def test_probe_azure_entra_cli_and_display_name_link_and_report_explain(
    tmp_path, monkeypatch, capsys
):
    run, _ = _runner()
    monkeypatch.setattr("keylineage.probe.run_tool", run)
    out = tmp_path / "entra-cli.json"
    assert main(["probe", "azure-entra", "--out", str(out), "--pause", "0"]) == 0
    assert TENANT_ID in capsys.readouterr().out
    loaded = load(str(out))

    # Join by display_name fallback (Terraform app with tf.* id and matching display_name)
    # plus an entra-app node with empty app_id.
    facts = Facts()
    facts.node(
        Node(
            "entra-app:tf.billing",
            "entra-app",
            (("app_id", "tf.billing"), ("display_name", "billing-api")),
        )
    )
    facts.node(Node("entra-app:empty", "entra-app", (("app_id", ""),)))
    gaps = _apply_azure_entra(facts, loaded)
    assert any(g["kind"] == "entra-broad-permission" for g in gaps)

    # Report explain with both allows/sent-to and non-allows incoming edge on an entra-app node.
    doc = {
        "nodes": [
            {"id": "entra-app:a", "kind": "entra-app", "attrs": {}},
            {"id": "azure-permission:rbac:/:Owner", "kind": "azure-permission", "attrs": {}},
            {"id": "file:main.tf", "kind": "file", "attrs": {}},
        ],
        "edges": [
            {
                "src": "entra-app:a",
                "dst": "azure-permission:rbac:/:Owner",
                "kind": "allows",
                "evidence": [{"file": "main.tf", "line": 1}],
            },
            {
                "src": "file:main.tf",
                "dst": "entra-app:a",
                "kind": "references",
                "evidence": [{"file": "main.tf", "line": 2}],
            },
        ],
    }
    explained = report_summary(doc)
    assert "Entra ID identities and permissions" in explained
    assert "allows" in explained


def test_probe_azure_entra_error_paths_malformed_payloads_and_load_validation(tmp_path):
    assert azure_entra_probe._json(b"x" * (azure_entra_probe.MAX_OUTPUT_BYTES + 1)) is None
    assert azure_entra_probe._json(b"{not-json") is None

    with pytest.raises(ValueError, match="pause must be between"):
        probe_azure_entra(lambda _: (0, b"{}", ""), _now, lambda _: None, pause_seconds=-1)

    # az not found (127)
    missing = probe_azure_entra(
        lambda _: (127, b"", "not found"), _now, lambda _: None, pause_seconds=0
    )
    assert not missing["complete"] and missing["problems"]

    # az account show fails / returns invalid tenant
    bad_acct = probe_azure_entra(
        lambda _: (1, b"", "please login"), _now, lambda _: None, pause_seconds=0
    )
    assert any("az login" in p for p in bad_acct["problems"])

    acct_ok = json.dumps(
        {"id": SUB_ID, "tenantId": TENANT_ID, "user": "u", "cloudName": "AzureCloud"}
    ).encode()

    # apps listing: non-throttling error + summary not-listed line
    def run_list_err(cmd):
        if cmd[:3] == ("az", "account", "show"):
            return 0, acct_ok, ""
        return 1, b"", "Forbidden"

    err_doc = probe_azure_entra(run_list_err, _now, lambda _: None, pause_seconds=0)
    assert err_doc["apps_listing"]["outcome"] == "not-listed"
    assert "apps not-listed: Forbidden" in summary(err_doc)

    # apps listing: invalid JSON
    def run_bad_json(cmd):
        if cmd[:3] == ("az", "account", "show"):
            return 0, acct_ok, ""
        return 0, b"{bad", ""

    bad_json_doc = probe_azure_entra(run_bad_json, _now, lambda _: None, pause_seconds=0)
    assert bad_json_doc["apps_listing"]["said"] == "the tool's reply is not JSON"

    # apps listing: JSON dict instead of list
    def run_not_list(cmd):
        if cmd[:3] == ("az", "account", "show"):
            return 0, acct_ok, ""
        return 0, b"{}", ""

    not_list_doc = probe_azure_entra(run_not_list, _now, lambda _: None, pause_seconds=0)
    assert not_list_doc["apps_listing"]["said"] == "the tool's reply is not a list"

    # Malformed nested items in apps, app_roles, and rbac (plus non-list app_roles & rbac)
    malformed_apps = [
        {
            "appId": APP_1,
            "id": OBJ_1,
            "displayName": "app-malformed",
            "passwordCredentials": ["bad", {"keyId": "not-a-guid"}],
            "requiredResourceAccess": [
                "bad",
                {"resourceAppId": "not-a-guid", "resourceAccess": []},
                {
                    "resourceAppId": GRAPH_APP,
                    "resourceAccess": ["bad", {"id": "not-a-guid", "type": "Role"}],
                },
            ],
        },
        {
            "appId": APP_2,
            "id": OBJ_2,
            "displayName": "app-nonlist-roles",
        },
        {
            "appId": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
            "id": "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
            "displayName": "app-cmd-error",
        },
    ]

    def run_malformed(cmd):
        if cmd[:3] == ("az", "account", "show"):
            return 0, acct_ok, ""
        if cmd[:4] == ("az", "ad", "app", "list"):
            return 0, json.dumps(malformed_apps).encode(), ""
        if cmd[:4] == ("az", "ad", "sp", "show"):
            target = cmd[cmd.index("--id") + 1]
            sp = (
                SP_1
                if target == APP_1
                else (SP_2 if target == APP_2 else "cccccccc-cccc-cccc-cccc-cccccccccccc")
            )
            return 0, json.dumps({"id": sp, "appId": target}).encode(), ""
        if cmd[:2] == ("az", "rest"):
            url = cmd[cmd.index("--url") + 1]
            if SP_1 in url:
                return 0, json.dumps(["bad", {"appRoleId": "not-a-guid"}]).encode(), ""
            if SP_2 in url:
                return 0, b"{}", ""
            return 1, b"", "Forbidden"
        if cmd[:4] == ("az", "role", "assignment", "list"):
            assignee = cmd[cmd.index("--assignee") + 1]
            if assignee == SP_1:
                return 0, json.dumps(["bad", {"roleDefinitionName": "", "scope": ""}]).encode(), ""
            if assignee == SP_2:
                return 0, b"{}", ""
            return 1, b"", "Forbidden"
        raise AssertionError(cmd)

    m_doc = probe_azure_entra(run_malformed, _now, lambda _: None, pause_seconds=0)
    assert m_doc["apps"][0]["credentials"] == []
    assert m_doc["apps"][0]["required_resource_access"] == []
    assert m_doc["apps"][0]["app_roles"]["entries"] == []
    assert m_doc["apps"][0]["rbac"]["entries"] == []
    assert m_doc["apps"][1]["app_roles"]["said"] == "the tool's reply is not a list"
    assert m_doc["apps"][1]["rbac"]["said"] == "the tool's reply is not a list"

    # load() rejects wrong kind and wrong major schema
    wrong_kind = tmp_path / "wrong.json"
    wrong_kind.write_text(json.dumps({"$keylineage": "probe", "kind": "other"}), encoding="utf-8")
    with pytest.raises(ValueError, match="not a keylineage probe of Azure Entra ID"):
        load(str(wrong_kind))

    wrong_schema = tmp_path / "schema.json"
    wrong_schema.write_text(
        json.dumps({"$keylineage": "probe", "kind": KIND, "schema": "99.0"}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="the probe has schema"):
        load(str(wrong_schema))
