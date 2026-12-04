"""A Key Vault reference whose vault is computed: the secret it names, in a vault not written.

Real templates write the secret's name and compute the vault, by Bicep's interpolation
(`VaultName=${keyVaultName}`) or by `format` (`VaultName={0}`). Such a reference binds its
setting's name to "secret NAME in a vault not written" (`azure-kv:NAME`). It is joined to no
listed secret, since which vault it means is not known; every listed secret of its name is
possibly meant (`vault-not-written`), and so never called dead.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from conftest import edges, write_tree
from test_azure_probe import Clock, az  # noqa: F401  (the fixture)

from keylineage import serving
from keylineage.audit import audit
from keylineage.azure_probe import load, probe_azure
from keylineage.model import Edge, Facts, azure_secret, gcp_secret, vault_mount, vault_path
from keylineage.probe import run_tool
from keylineage.readers.python import endpoint, env, route
from keylineage.scan import scan, to_json

ENTRY = {"name": "forgotten", "enabled": True, "created": None, "updated": None, "expires": None}
SETTINGS = """
param keyVaultName string

resource app 'Microsoft.Web/sites@2023-12-01' = {
  properties: {
    siteConfig: {
      appSettings: [
        {
          name: 'FORGOTTEN_KEY'
          value: '@Microsoft.KeyVault(VaultName=${keyVaultName};SecretName=FORGOTTEN)'
        }
        {
          name: 'NOWHERE_KEY'
          value: '@Microsoft.KeyVault(VaultName=${keyVaultName};SecretName=nowhere)'
        }
      ]
    }
  }
}
"""


@pytest.mark.parametrize(
    ("reference", "node"),
    [
        ("@Microsoft.KeyVault(VaultName=${keyVaultName};SecretName=api-key)", "azure-kv:api-key"),
        ("@Microsoft.KeyVault(VaultName={0};SecretName=api-key)", "azure-kv:api-key"),
        ("@Microsoft.KeyVault(VaultName=kv-${env}-{1};SecretName=api-key)", "azure-kv:api-key"),
        ("@Microsoft.KeyVault(VaultName=prod-kv;SecretName=api-key)", "azure-kv:prod-kv/api-key"),
    ],
)
def test_a_vault_computed_is_a_vault_not_written(tmp_path, reference, node):
    document = scan(write_tree(tmp_path, {"main.bicep": f"param a string = '{reference}'\n"}))
    assert [e["dst"] for e in edges(document, "mentions")] == [node]
    assert document["unresolved"] == []
    (found,) = [n for n in document["nodes"] if n["id"] == node]
    assert found["attrs"].get("vault", "") == ("prod-kv" if "/" in node else "")


@pytest.mark.parametrize(
    "reference",
    [
        "@Microsoft.KeyVault(VaultName=\\${keyVaultName};SecretName=api-key)",  # escaped: text
        "@Microsoft.KeyVault(VaultName=${keyVault.name};SecretName=${secret.name})",
        "@Microsoft.KeyVault(VaultName=;SecretName=api-key)",
        "@Microsoft.KeyVault(VaultName=kv_${env};SecretName=api-key)",
        "@Microsoft.KeyVault(VaultName={x};SecretName=api-key)",
        "@Microsoft.KeyVault(VaultName={123};SecretName=api-key)",
        "@Microsoft.KeyVault(VaultName=${};SecretName=api-key)",
        "@Microsoft.KeyVault(VaultName=ab;SecretName=api-key)",  # too short to be a vault, and not computed
    ],
)
def test_a_vault_that_is_not_one_computed_name_is_still_unresolved(tmp_path, reference):
    document = scan(write_tree(tmp_path, {"main.bicep": f"param a string = '{reference}'\n"}))
    assert edges(document, "mentions") == []
    assert [u["reader"] for u in document["unresolved"]] == ["azure.keyvault-reference"]


def test_an_app_setting_binds_its_name_to_the_secret_in_a_vault_not_written(tmp_path):
    document = scan(write_tree(tmp_path, {"main.bicep": SETTINGS}))
    named = sorted((e["name"], e["dst"]) for e in edges(document, "mentions") if e["name"])
    assert named == [("FORGOTTEN_KEY", "azure-kv:FORGOTTEN"), ("NOWHERE_KEY", "azure-kv:nowhere")]
    assert document["unresolved"] == []


def test_every_listed_secret_of_its_name_is_possibly_meant_and_none_is_called_dead(az, tmp_path):  # noqa: F811
    (az / "vaults.json").write_text(json.dumps([{"name": "Prod-KV"}, {"name": "dev-kv"}]))
    (az / "dev-kv.secrets").write_text(json.dumps([ENTRY]))
    path = tmp_path / "az.json"
    path.write_text(to_json(probe_azure(run_tool, Clock().now, Clock().sleep, 0)))
    document = scan(
        write_tree(tmp_path / "tree", {"main.bicep": SETTINGS}), probes=[load(str(path))]
    )
    by_node = {g["node"]: (g["kind"], g["detail"]) for g in document["gaps"]}

    meant = "stored; a reference that does not write its vault may mean it: azure-kv:FORGOTTEN"
    # Key Vault does not tell names apart by case, so `FORGOTTEN` may mean `forgotten`, in either vault.
    assert by_node["azure-kv:prod-kv/forgotten"] == ("vault-not-written", meant)
    assert by_node["azure-kv:dev-kv/forgotten"] == ("vault-not-written", meant)
    assert by_node["azure-kv:nowhere"] == (
        "not-probed",
        "referenced with no vault written; no vault listed holds it, and the reference may mean a vault of another subscription",
    )
    assert by_node["azure-kv:prod-kv/api-key"][0] == "no-reference-read"
    # Which vault it means is not known: it is joined to none.
    assert edges(document, "in-secret") == []
    text = audit(document)
    assert (
        "  Stored, and possibly meant by a reference that does not write its Key Vault (2)\n"
        "    azure-kv:dev-kv/forgotten   az.json:1\n"
        "    azure-kv:prod-kv/forgotten   az.json:1\n" in text
    )


def test_a_secret_kept_for_a_certificate_stays_out_of_it(az, tmp_path):  # noqa: F811
    (az / "vaults.json").write_text(json.dumps([{"name": "Prod-KV"}, {"name": "dev-kv"}]))
    (az / "dev-kv.secrets").write_text(json.dumps([ENTRY | {"managed": True}]))
    path = tmp_path / "az.json"
    path.write_text(to_json(probe_azure(run_tool, Clock().now, Clock().sleep, 0)))
    document = scan(
        write_tree(tmp_path / "tree", {"main.bicep": SETTINGS}), probes=[load(str(path))]
    )
    assert "azure-kv:dev-kv/forgotten" not in {g["node"] for g in document["gaps"]}


def test_the_sample_s_setting_with_a_computed_vault_is_bound():
    sample = Path(__file__).parent.parent / "examples" / "sample"
    document = scan(str(sample), exclude=["argo"])
    assert ("LANGSMITH_API_KEY", "azure-kv:langsmith-api-key") in {
        (e["name"], e["dst"]) for e in edges(document, "mentions")
    }


@pytest.mark.parametrize(
    ("mine", "theirs", "kind"),
    [
        (azure_secret("", "orders"), azure_secret("prod-kv", "orders"), "key-not-traced"),
        (gcp_secret("", "orders"), gcp_secret("prod-proj", "orders"), "key-not-traced"),
        (vault_mount("", "orders"), vault_mount("secret", "orders"), "key-not-traced"),
        (azure_secret("dev-kv", "orders"), azure_secret("prod-kv", "orders"), "key-mismatch"),
        (gcp_secret("dev-proj", "orders"), gcp_secret("prod-proj", "orders"), "key-mismatch"),
        (vault_mount("kv", "orders"), vault_mount("secret", "orders"), "key-mismatch"),
        (vault_path("secret/data/a"), vault_path("secret/data/b"), "key-mismatch"),
    ],
)
def test_an_entry_that_does_not_write_where_it_is_is_no_mismatch(mine, theirs, kind):
    facts = Facts()
    served = facts.node(route("api", "GET", "/a"))
    facts.edge(Edge(served, facts.node(env("api", "KEY")), "reads"))
    facts.edge(Edge(facts.node(env("api", "KEY")), facts.node(theirs), "bound-to"))
    caller = facts.node(env("shop", "KEY"))
    facts.edge(Edge(caller, facts.node(mine), "bound-to"))
    facts.edge(Edge(caller, facts.node(endpoint("GET", "api.acme.internal", "/a")), "sent-to"))

    (gap,) = serving.join(facts, [serving.parse("api.acme.internal=api")])
    assert gap["kind"] == kind
    if kind == "key-not-traced":
        assert "does not write its vault, project or mount" in gap["detail"]
