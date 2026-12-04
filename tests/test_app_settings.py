"""Azure App Service app settings: a name bound to the Key Vault secret its value references.

By Microsoft's pages (read 2026-11-30): app settings reach the code as environment variables; a
value may be `@Microsoft.KeyVault(SecretUri=...)` or `@Microsoft.KeyVault(VaultName=...;SecretName=...)`;
`siteConfig.appSettings` is a list of `name` and `value`, so the name is on another line.
"""

from __future__ import annotations

import json

from conftest import edges, unresolved

from keylineage.scan import scan

BICEP = """
param vault string

resource app 'Microsoft.Web/sites@2023-12-01' = {
  name: 'api'
  properties: {
    siteConfig: {
      appSettings: [
        {
          name: 'OPENAI_KEY'
          value: '@Microsoft.KeyVault(SecretUri=https://ml-kv.vault.azure.net/secrets/openai/)'
        }
        { name: 'PINECONE_KEY', value: '@Microsoft.KeyVault(VaultName=ml-kv;SecretName=pinecone;SecretVersion=0123456789abcdef0123456789abcdef)' }
        {
          name: 'COMPUTED'
          value: '@Microsoft.KeyVault(VaultName=${vault};SecretName=x)'
        }
        {
          name: 'Logging.Level'
          value: '@Microsoft.KeyVault(VaultName=ml-kv;SecretName=logging)'
        }
        {
          name: 'PLAIN'
          value: 'info'
        }
        {
          // a comment makes it an object this reader does not take
          name: 'COMMENTED'
          value: '@Microsoft.KeyVault(VaultName=ml-kv;SecretName=commented)'
        }
        {
          name: 'EXTRA'
          value: '@Microsoft.KeyVault(VaultName=ml-kv;SecretName=extra)'
          slotSetting: true
        }
        {
          name: 'NOTED'
          value: '@Microsoft.KeyVault(VaultName=ml-kv;SecretName=noted)'
          note: 'a third string property'
        }
      ]
    }
  }
}
"""


def bound(document: dict) -> list[tuple[str, str, dict]]:
    return sorted(
        (e["name"], e["dst"], e["attrs"])
        for e in edges(document, "mentions")
        if any(v["reader"] == "azure.app-setting" for v in e["evidence"])
    )


def test_bicep_app_settings_bind_each_name_to_its_secret(tree):
    document = scan(
        tree({"infra/app.bicep": BICEP, "app/main.py": "import os\nos.environ['OPENAI_KEY']\n"})
    )

    assert bound(document) == [
        ("COMPUTED", "azure-kv:x", {}),  # in a vault not written
        ("OPENAI_KEY", "azure-kv:ml-kv/openai", {}),
        ("PINECONE_KEY", "azure-kv:ml-kv/pinecone", {"version": "0123456789abcdef0123456789abcdef"}),
    ]  # fmt: skip
    # The bare mention of each reference's line is not listed beside it.
    assert {e["dst"] for e in edges(document, "mentions") if not e["name"]} == {
        "azure-kv:ml-kv/logging",
        "azure-kv:ml-kv/commented",
        "azure-kv:ml-kv/extra",
        "azure-kv:ml-kv/noted",
    }
    assert [(u["line"], u["reason"][:40]) for u in document["unresolved"] if u["reader"] == "azure.app-setting"] == [
        (19, "the name the app sees depends on its sys")
    ]  # fmt: skip
    assert not [g for g in document["gaps"] if g["kind"] == "no-binding-read"]


def test_an_arm_template_s_app_settings(tree):
    template = {
        "resources": [
            {
                "type": "Microsoft.Web/sites",
                "properties": {
                    "siteConfig": {
                        "appSettings": [
                            {"name": "OPENAI_KEY", "value": "@Microsoft.KeyVault(VaultName=ml-kv;SecretName=openai)"},
                            {"name": "a:b", "value": "@Microsoft.KeyVault(VaultName=ml-kv;SecretName=nested)"},
                            {"name": "bad name!", "value": "@Microsoft.KeyVault(VaultName=ml-kv;SecretName=bad)"},
                            {"name": "PLAIN", "value": "x"},
                            {"name": "THREE", "value": "@Microsoft.KeyVault(VaultName=ml-kv;SecretName=three)", "slotSetting": True},
                        ]
                    }
                },
            }
        ]
    }  # fmt: skip
    document = scan(tree({"azuredeploy.json": json.dumps(template, indent=2)}))

    assert [(name, dst) for name, dst, _ in bound(document)] == [
        ("OPENAI_KEY", "azure-kv:ml-kv/openai")
    ]
    reasons = [u["reason"] for u in document["unresolved"] if u["reader"] == "azure.app-setting"]
    assert sorted(reasons) == [
        "the name is computed, or not one an app setting may have",
        "the name the app sees depends on its system: on Linux `.` is `_` and `:` is `__`",
    ]


def test_a_file_without_a_key_vault_reference_is_not_read(tree):
    document = scan(
        tree(
            {
                "x.bicep": "var a = { name: 'A', value: 'b' }\n",
                "y.json": '[{"name": "A", "value": "b"}]',
            }
        )
    )

    assert bound(document) == [] and unresolved(document) == []
