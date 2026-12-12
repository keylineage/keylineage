"""Terraform and OpenTofu: the store entries a module reads, those it manages, and the values it copies from one to another."""

from __future__ import annotations

import pytest
from conftest import write_tree

from keylineage.audit import audit
from keylineage.diff import diff
from keylineage.readers import terraform
from keylineage.scan import scan
from keylineage.whouses import lists as whouses_lists
from keylineage.whouses import who_uses

READS = """
data "aws_secretsmanager_secret_version" "db" {
  secret_id     = "prod/db"
  version_stage = "AWSCURRENT"
}
data "aws_secretsmanager_secret" "by_arn" {
  arn = "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/api-AbCdEf"
}
data "aws_secretsmanager_secret" "by_name" {
  name = "prod/named"
  lifecycle {
    postcondition {
      condition = true
    }
  }
}
data "aws_ssm_parameter" "versioned" { name = "/app/key:3" }
data "aws_ssm_parameter" "plain" { name = "/app/plain" }
data "google_secret_manager_secret_version" "k" {
  secret  = local.gsecret
  project = var.project
}
data "google_secret_manager_secret_version_access" "whole" {
  secret = "projects/other-proj/secrets/whole"
}
data "google_secret_manager_secret" "meta" { secret_id = "meta" }
data "azurerm_key_vault" "kv" {
  name                = "KV-${var.env}"
  resource_group_name = "rg"
}
data "azurerm_key_vault_secret" "s" {
  name         = "openai-key"
  key_vault_id = data.azurerm_key_vault.kv.id
}
data "vault_kv_secret_v2" "v" {
  mount = vault_mount.kv.path
  name  = "app/db"
}
data "vault_generic_secret" "g" { path = "secret/data/legacy" }
data "vault_kv_secret" "one" { path = "/kv1/batch/" }
data "google_secret_manager_secret_version" "built" {
  secret = "projects/$PROJECT_ID/secrets/built"
}
resource "vault_mount" "kv" { path = "secret" }
"""
LOCALS = """
locals { gsecret = "api-key" }
variable "project" { default = "default-proj" }
variable "env" {}
"""


def line_of(text: str, written: str) -> int:
    """The line a block starts on, in the file as `write_tree` writes it."""
    return text.lstrip("\n").splitlines().index(written) + 1


def edges(document: dict, kind: str) -> dict[str, dict]:
    return {
        e["dst"] if kind != "copied-from" else e["src"]: e
        for e in document["edges"]
        if e["kind"] == kind
    }


def unresolved(document: dict) -> list[tuple[str, int, str, str, str]]:
    return sorted(
        (u["file"], u["line"], u["reader"], u["reason"], u["text"]) for u in document["unresolved"]
    )


def test_each_data_source_that_reads_a_store_entry_is_a_reference_to_it(tmp_path):
    root = write_tree(
        tmp_path / "t",
        {
            "infra/main.tf": READS,
            "infra/locals.tf": LOCALS,
            "infra/terraform.tfvars": 'project = "example-project"\nenv = "prod"\n# a block sets no variable\nproject_block {\n  project = "other"\n}\n',
        },
    )
    document = scan(root)
    reads = edges(document, "reads")
    assert sorted(reads) == [
        "aws-sm:arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/api-AbCdEf",
        "aws-sm:prod/db",
        "aws-sm:prod/named",
        "aws-ssm:/app/key",
        "aws-ssm:/app/plain",
        "azure-kv:kv-prod/openai-key",
        "gcp-sm:built",
        "gcp-sm:example-project/api-key",
        "gcp-sm:meta",
        "gcp-sm:other-proj/whole",
        "vault:[secret]app/db",
        "vault:kv1/batch",
        "vault:secret/data/legacy",
    ]
    assert reads["aws-sm:prod/db"]["src"] == "file:infra/main.tf"
    assert reads["aws-sm:prod/db"]["evidence"] == [
        {
            "file": "infra/main.tf",
            "line": 1,
            "reader": "terraform.data",
            "text": "data aws_secretsmanager_secret_version.db",
        }
    ]
    assert reads["azure-kv:kv-prod/openai-key"]["evidence"][0]["line"] == line_of(
        READS, 'data "azurerm_key_vault_secret" "s" {'
    )
    # A module reads nothing it does not name: no other edge, and nothing unresolved.
    assert {e["kind"] for e in document["edges"]} - {"mentions"} == {"reads"}
    assert document["unresolved"] == []


def test_a_variables_file_terraform_loads_by_itself_sets_a_variable_and_its_default_holds_otherwise(
    tmp_path,
):
    files = {"a/main.tf": READS, "a/locals.tf": LOCALS, "a/x.auto.tfvars": 'env = "dev"\n'}
    reads = edges(scan(write_tree(tmp_path / "t", files)), "reads")
    assert "gcp-sm:default-proj/api-key" in reads and "azure-kv:kv-dev/openai-key" in reads
    # A variables file of another directory, or one only `-var-file` loads, sets nothing here.
    files = {
        "a/main.tf": READS,
        "a/locals.tf": LOCALS,
        "b/terraform.tfvars": 'env = "b"\n',
        "a/prod.tfvars": 'env = "p"\n',
    }
    document = scan(write_tree(tmp_path / "u", files))
    assert not any(node.startswith("azure-kv:") for node in edges(document, "reads"))
    assert (
        "a/main.tf",
        line_of(READS, 'data "azurerm_key_vault_secret" "s" {'),
        "terraform.data",
        "the key vault's name is computed",
        "data azurerm_key_vault_secret.s",
    ) in unresolved(document)


def test_each_resource_that_makes_an_entry_or_writes_its_value_manages_it(tmp_path):
    text = """
resource "aws_secretsmanager_secret" "s" { name = "prod/made" }
resource "aws_secretsmanager_secret_version" "v" {
  secret_id     = aws_secretsmanager_secret.s.id
  secret_string = "x"
}
resource "aws_ssm_parameter" "p" {
  name  = "/app/made"
  type  = "SecureString"
  value = "x"
}
resource "google_secret_manager_secret" "g" {
  secret_id = "made-here"
  project   = "example-project"
}
resource "google_secret_manager_secret_version" "gv" {
  secret      = google_secret_manager_secret.g.id
  secret_data = "x"
}
resource "google_secret_manager_secret" "alone" { secret_id = "alone" }
resource "aws_secretsmanager_secret" "by_arn" { name = "prod/by-arn" }
resource "aws_secretsmanager_secret_version" "by_arn" {
  secret_id     = aws_secretsmanager_secret.by_arn.arn
  secret_string = "x"
}
resource "azurerm_key_vault" "kv" { name = "kv-made" }
resource "azurerm_key_vault_secret" "a" {
  name         = "made"
  value        = "x"
  key_vault_id = azurerm_key_vault.kv.id
}
resource "vault_kv_secret_v2" "v" {
  mount     = "secret"
  name      = "app/made"
  data_json = "{}"
}
resource "vault_generic_secret" "g" {
  path      = "secret/made"
  data_json = "{}"
}
resource "databricks_secret_scope" "app" { name = "app" }
resource "databricks_secret" "d" {
  scope        = databricks_secret_scope.app.name
  key          = "token"
  string_value = "x"
}
resource "github_actions_secret" "s" {
  repository      = "app"
  secret_name     = "API_KEY"
  plaintext_value = "x"
}
resource "github_actions_environment_secret" "e" {
  repository      = "app"
  environment     = "prod"
  secret_name     = "deploy_key"
  plaintext_value = "x"
}
resource "aws_iam_user" "u" { name = "not a store entry" }
"""
    document = scan(write_tree(tmp_path / "t", {"main.tofu": text}))
    manages = edges(document, "manages")
    assert sorted(manages) == [
        "aws-sm:prod/by-arn",
        "aws-sm:prod/made",
        "aws-ssm:/app/made",
        "azure-kv:kv-made/made",
        "databricks:app/token",
        "gcp-sm:alone",
        "gcp-sm:example-project/made-here",
        "gh-secret:app:API_KEY",
        "gh-secret:app:DEPLOY_KEY",
        "vault:[secret]app/made",
        "vault:secret/made",
    ]
    # The secret and its version are one entry, each place recorded; a version names its secret by id or by ARN.
    assert [e["line"] for e in manages["aws-sm:prod/made"]["evidence"]] == [1, 2]
    assert len(manages["aws-sm:prod/by-arn"]["evidence"]) == 2
    assert manages["aws-sm:prod/made"]["evidence"][1]["reader"] == "terraform.resource"
    assert document["unresolved"] == []


def test_a_value_written_from_a_data_source_is_a_copy_of_the_entry_it_reads(tmp_path):
    text = (
        READS
        + """
resource "github_actions_secret" "s" {
  repository      = "app"
  secret_name     = "DB_PASSWORD"
  plaintext_value = data.aws_secretsmanager_secret_version.db.secret_string
}
resource "google_secret_manager_secret_version" "gv" {
  secret      = "projects/example-project/secrets/copied"
  secret_data = "${data.azurerm_key_vault_secret.s.value}"
}
resource "databricks_secret" "d" {
  scope        = "app"
  key          = "token"
  string_value = data.vault_kv_secret_v2.v.data["token"]
}
resource "aws_ssm_parameter" "not_a_copy" {
  name  = "/app/prefixed"
  value = "Bearer ${data.aws_ssm_parameter.plain.value}"
}
resource "aws_ssm_parameter" "not_a_value" {
  name  = "/app/arn"
  value = data.aws_secretsmanager_secret_version.db.arn
}
resource "aws_ssm_parameter" "not_read_here" {
  name  = "/app/elsewhere"
  value = data.aws_secretsmanager_secret_version.missing.secret_string
}
resource "github_actions_environment_secret" "e" {
  repository  = "app"
  environment = "prod"
  secret_name = "ENV_DB"
  value       = data.aws_secretsmanager_secret_version.db.secret_string
}
resource "azurerm_key_vault_secret" "write_only" {
  name         = "write-only"
  value_wo     = data.aws_ssm_parameter.plain.value
  key_vault_id = data.azurerm_key_vault.kv.id
}
resource "aws_ssm_parameter" "computed" {
  name  = "/app/computed"
  value = jsondecode(data.aws_secretsmanager_secret_version.db.secret_string)["k"]
}
resource "aws_ssm_parameter" "chosen" {
  name  = "/app/chosen"
  value = data.aws_secretsmanager_secret_version.db.secret_string != "" ? data.aws_secretsmanager_secret_version.db.secret_string : "none"
}
"""
    )
    document = scan(
        write_tree(
            tmp_path / "t",
            {
                "main.tf": text,
                "locals.tf": LOCALS,
                "terraform.tfvars": 'project = "p-123456"\nenv = "prod"\n',
            },
        )
    )
    copies = {(e["src"], e["dst"]) for e in document["edges"] if e["kind"] == "copied-from"}
    assert copies == {
        ("gh-secret:app:DB_PASSWORD", "aws-sm:prod/db"),
        ("gh-secret:app:ENV_DB", "aws-sm:prod/db"),
        ("azure-kv:kv-prod/write-only", "aws-ssm:/app/plain"),
        ("gcp-sm:example-project/copied", "azure-kv:kv-prod/openai-key"),
        ("databricks:app/token", "vault:[secret]app/db"),
    }
    (copy,) = [
        e
        for e in document["edges"]
        if e["kind"] == "copied-from" and e["src"] == "gh-secret:app:DB_PASSWORD"
    ]
    assert copy["evidence"] == [
        {
            "file": "main.tf",
            "line": line_of(
                text, "  plaintext_value = data.aws_secretsmanager_secret_version.db.secret_string"
            ),
            "reader": "terraform.copy",
            "text": "github_actions_secret.s.plaintext_value",
        }
    ]


@pytest.mark.parametrize(
    ("block", "reason"),
    [
        (
            'data "aws_secretsmanager_secret_version" "c" { secret_id = lookup(var.m, "x") }',
            "secret_id is computed",
        ),
        (
            'data "aws_secretsmanager_secret_version" "c" { secret_id = var.unset }',
            "secret_id is computed",
        ),
        (
            'data "aws_secretsmanager_secret_version" "c" { secret_id = "has space" }',
            "the entry is not named plainly",
        ),
        ('data "aws_ssm_parameter" "c" { name = "has space:3" }', "the entry is not named plainly"),
        ('data "azurerm_key_vault_secret" "c" { name = "n" }', "key_vault_id is not written"),
        (
            'data "azurerm_key_vault_secret" "c" {\n  name = "n"\n  key_vault_id = var.vault_id\n}',
            "key_vault_id is not a key vault's id written in this module",
        ),
        (
            'data "azurerm_key_vault_secret" "c" {\n  name = "n"\n  key_vault_id = data.azurerm_key_vault.nope.id\n}',
            "key_vault_id is not a key vault's id written in this module",
        ),
        (
            'data "azurerm_key_vault_secret" "c" {\n  name = "n"\n  key_vault_id = "/subscriptions/x"\n}',
            "key_vault_id is not a key vault's id written in this module",
        ),
        (
            'data "azurerm_key_vault_secret" "c" {\n  name = "n"\n  key_vault_id = aws_secretsmanager_secret.s.id\n}\nresource "aws_secretsmanager_secret" "s" { name = "x" }',
            "key_vault_id is not a key vault's id written in this module",
        ),
        (
            'data "azurerm_key_vault_secret" "c" {\n  name = "n"\n  key_vault_id = azurerm_key_vault.kv.name\n}\nresource "azurerm_key_vault" "kv" { name = "kv" }',
            "key_vault_id is not a key vault's id written in this module",
        ),
        (
            'data "azurerm_key_vault_secret" "c" {\n  name = "bad name"\n  key_vault_id = azurerm_key_vault.kv.id\n}\nresource "azurerm_key_vault" "kv" { name = "kv-a" }',
            "the entry is not named plainly",
        ),
        (
            'data "google_secret_manager_secret_version" "c" { secret = "not/an/id" }',
            "secret is not a secret id",
        ),
        (
            'data "google_secret_manager_secret_version" "c" {\n  secret = "s"\n  project = "Bad_Project"\n}',
            "secret is not a secret id",
        ),
        (
            'data "google_secret_manager_secret_version" "c" { secret = google_secret_manager_secret.g.id }\nresource "google_secret_manager_secret" "g" { secret_id = var.unset }',
            "secret: secret_id is computed",
        ),
        (
            'data "vault_kv_secret_v2" "c" {\n  mount = "secret"\n  name = "../up"\n}',
            "the entry is not named plainly",
        ),
        ('data "vault_generic_secret" "c" { path = "a b" }', "the entry is not named plainly"),
        (
            'resource "databricks_secret" "c" {\n  scope = "a b"\n  key = "k"\n}',
            "the entry is not named plainly",
        ),
        (
            'resource "github_actions_secret" "c" { secret_name = "K" }',
            "the entry is not named plainly",
        ),
        (
            'data "aws_secretsmanager_secret_version" "c" { secret_id = "a\\\\b" }',
            "secret_id is computed",
        ),
        (
            'data "aws_secretsmanager_secret_version" "c" { secret_id = "$${literal}" }',
            "secret_id is computed",
        ),
        (
            'data "aws_secretsmanager_secret_version" "c" { secret_id = "${local.a}" }\nlocals {\n  a = local.b\n  b = local.a\n}',
            "secret_id is computed",
        ),
        (
            'data "aws_secretsmanager_secret_version" "c" { secret_id = "${upper(local.a)}" }\nlocals { a = "x" }',
            "secret_id is computed",
        ),
        (
            'data "aws_secretsmanager_secret_version" "c" { secret_id = <<EOT\nx\nEOT\n}',
            "secret_id is computed",
        ),
        (
            'data "aws_secretsmanager_secret_version" "c" { secret_id = module.m.id }',
            "secret_id is computed",
        ),
        (
            'data "aws_secretsmanager_secret_version" "c" { secret_id = "%{ if true }a%{ endif }" }',
            "secret_id is computed",
        ),
        (
            'data "aws_secretsmanager_secret_version" "c" { secret_id = ["a"][0] }',
            "secret_id is computed",
        ),
        (
            'data "aws_secretsmanager_secret_version" "c" { secret_id = aws_iam_user.u.name }\nresource "aws_iam_user" "u" { name = "x" }',
            "secret_id is computed",
        ),
        (
            'data "aws_secretsmanager_secret_version" "c" { secret_id = aws_secretsmanager_secret.s.tags }\nresource "aws_secretsmanager_secret" "s" { name = "x" }',
            "secret_id is computed",
        ),
        (
            'data "aws_secretsmanager_secret_version" "c" { secret_id = aws_secretsmanager_secret.nope.id }',
            "secret_id is computed",
        ),
    ],
)
def test_an_entry_that_cannot_be_told_is_listed_as_unresolved_with_why(tmp_path, block, reason):
    document = scan(write_tree(tmp_path / "t", {"main.tf": block + "\n"}))
    assert not any(
        e["kind"] in ("reads", "manages") and e["evidence"][0]["line"] == 1
        for e in document["edges"]
    )
    (found,) = [
        u for u in document["unresolved"] if u["reader"].startswith("terraform.") and u["line"] == 1
    ]
    assert (found["line"], found["reason"]) == (1, reason)


def test_what_is_not_a_store_entry_is_not_read(tmp_path):
    text = """
resource "aws_iam_user" "u" { name = "x" }
data "aws_caller_identity" "me" {}
locals { a = "b" }
module "m" { source = "./m" }
resource "aws_ssm_parameter" "${var.x}" { name = "/p" }
resource "only_one_label" {}
resource "aws_ssm_parameter" { name = "/one-label" }
data "databricks_secret" "only_a_resource_writes_one" {
  scope = "a"
  key   = "b"
}
terraform { required_version = ">= 1.6" }
"""
    document = scan(write_tree(tmp_path / "t", {"main.tf": text}))
    assert document["edges"] == [] and document["unresolved"] == []


def test_a_bare_word_label_is_a_label(tmp_path):
    document = scan(
        write_tree(tmp_path / "t", {"main.tf": 'data aws_ssm_parameter p { name = "/bare" }\n'})
    )
    assert sorted(edges(document, "reads")) == ["aws-ssm:/bare"]


def test_a_file_too_large_is_said_so_and_not_parsed(tmp_path, monkeypatch):
    monkeypatch.setattr(terraform, "MAX_BYTES", 10)
    document = scan(write_tree(tmp_path / "t", {"main.tf": READS}))
    assert ("main.tf", 1, "terraform.data", "too large to read as Terraform", "") in unresolved(
        document
    )
    assert not any(e["kind"] == "reads" for e in document["edges"])


def test_only_terraform_files_and_the_variables_files_it_loads_are_read_as_terraform():
    assert (
        terraform.is_terraform("a/main.tf")
        and terraform.is_terraform("a/main.tofu")
        and not terraform.is_terraform("a/main.tfvars")
    )
    assert (
        terraform.is_tfvars("a/terraform.tfvars")
        and terraform.is_tfvars("a/prod.auto.tfvars")
        and not terraform.is_tfvars("a/prod.tfvars")
    )


def test_an_entry_a_module_manages_is_in_use_and_never_a_dead_candidate(tmp_path):
    text = 'resource "aws_secretsmanager_secret" "s" { name = "prod/made" }\n'
    findings = audit(scan(write_tree(tmp_path / "t", {"main.tf": text})))
    assert "aws-sm:prod/made" in findings.split("In use", 1)[1]


def test_what_a_module_starts_to_manage_and_to_copy_is_said_by_the_diff(tmp_path):

    old = scan(write_tree(tmp_path / "old", {"main.tf": READS, "locals.tf": LOCALS}))
    made = 'resource "github_actions_secret" "s" {\n  repository = "app"\n  secret_name = "DB"\n  plaintext_value = data.aws_secretsmanager_secret_version.db.secret_string\n}\n'
    new = scan(write_tree(tmp_path / "new", {"main.tf": READS + made, "locals.tf": LOCALS}))
    added = diff(old, new).split("Added")[1]
    assert "  file:main.tf  manages  gh-secret:app:DB\n" in added
    assert "  gh-secret:app:DB  copied-from  aws-sm:prod/db\n" in added


def test_terraform_entra_permissions_rbac_and_who_uses_linkage(tmp_path):
    tf = """
resource "azuread_application" "svc" {
  display_name = "billing-svc"
  required_resource_access {
    resource_app_id = "00000003-0000-0000-c000-000000000000"
    resource_access {
      id   = "df021288-bdef-4463-88db-98f22de89214"
      type = "Role"
    }
  }
}

resource "azuread_service_principal" "svc" {
  client_id = azuread_application.svc.client_id
}

resource "azuread_application_password" "svc" {
  application_id = azuread_application.svc.id
}

resource "azurerm_key_vault" "prod" {
  name = "prod-kv"
}

resource "azurerm_key_vault_secret" "svc_secret" {
  name         = "billing-client-secret"
  value        = azuread_application_password.svc.value
  key_vault_id = azurerm_key_vault.prod.id
}

resource "azurerm_role_assignment" "kv_reader" {
  scope                = "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/prod-kv"
  role_definition_name = "Key Vault Secrets User"
  principal_id         = azuread_service_principal.svc.object_id
}

resource "azurerm_key_vault_access_policy" "legacy" {
  key_vault_id       = azurerm_key_vault.prod.id
  object_id          = azuread_service_principal.svc.object_id
  secret_permissions = ["Get", "List"]
}
"""
    document = scan(write_tree(tmp_path / "t", {"main.tf": tf}))
    edges = {(e["src"], e["kind"], e["dst"]) for e in document["edges"]}
    assert ("azure-kv:prod-kv/billing-client-secret", "sent-to", "entra-app:tf.svc") in edges
    assert (
        "entra-app:tf.svc",
        "allows",
        "azure-permission:api-access:graph.microsoft.com:User.Read.All",
    ) in edges
    assert (
        "azure-permission:api-access:graph.microsoft.com:User.Read.All",
        "allows",
        "host:graph.microsoft.com",
    ) in edges
    assert (
        "entra-app:tf.svc",
        "allows",
        "azure-permission:rbac:/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/prod-kv:Key Vault Secrets User",
    ) in edges
    assert (
        "azure-permission:rbac:/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/prod-kv:Key Vault Secrets User",
        "allows",
        "host:prod-kv.vault.azure.net",
    ) in edges

    text = "\n".join(whouses_lists(who_uses(document, "azure-kv:prod-kv/billing-client-secret")))
    assert "sent to  entra-app:tf.svc" in text
    assert "allows  azure-permission:api-access:graph.microsoft.com:User.Read.All" in text
    assert "allows  host:prod-kv.vault.azure.net" in text


def test_terraform_entra_all_resource_shapes_and_edge_cases(tmp_path):
    tf = """
locals {
  app_ref = azuread_application.svc.id
  plain   = "not-a-ref"
  loop_a  = local.loop_b
  loop_b  = local.loop_a
}

resource "azuread_application" "empty" {}

resource "azuread_application" "svc" {
  display_name = "edge-svc"
  web {}
  required_resource_access {}
  required_resource_access {
    resource_app_id = "00000003-0000-0000-c000-000000000000"
    other {}
    resource_access {}
    resource_access {
      type = "Role"
    }
  }
}

resource "azuread_service_principal" "literal_guid" {
  client_id = "11111111-1111-1111-1111-111111111111"
}

resource "azuread_service_principal" "non_guid" {
  client_id = "not-a-guid"
}

resource "azurerm_role_assignment" "non_guid_ref" {
  scope                = azurerm_resource_group.rg.id
  role_definition_name = "Reader"
  principal_id         = azuread_service_principal.non_guid.object_id
}

resource "azuread_service_principal" "graph_sp" {
  client_id = "00000003-0000-0000-c000-000000000000"
}

resource "azuread_application_password" "orphan" {}

resource "azurerm_key_vault" "kv" {
  name = "edge-kv"
}

resource "azurerm_storage_account" "st" {
  name = "edgestorage"
}

resource "azurerm_cognitive_account" "ai" {
  name = "edge-ai"
}

resource "azurerm_servicebus_namespace" "sb" {
  name = "edge-sb"
}

resource "azurerm_resource_group" "rg" {
  name = "edge-rg"
}

resource "azurerm_key_vault_secret" "orphan_sec" {
  name         = "orphan"
  value        = azuread_application_password.orphan.value
  key_vault_id = azurerm_key_vault.kv.id
}

resource "azuread_application_api_access" "ok" {
  application_id = local.app_ref
  api_client_id  = "00000003-0000-0000-c000-000000000000"
  role_ids       = ["df021288-bdef-4463-88db-98f22de89214", ""]
}

resource "azuread_application_api_access" "missing_app" {
  api_client_id = "00000003-0000-0000-c000-000000000000"
  scope_ids     = ["df021288-bdef-4463-88db-98f22de89214"]
}

resource "azuread_app_role_assignment" "known_graph" {
  principal_object_id = azuread_service_principal.literal_guid.object_id
  resource_object_id  = azuread_service_principal.graph_sp.object_id
  app_role_id         = "1bfefb4e-e0b5-418b-a88f-73c46d2cc8e9"
}

resource "azuread_app_role_assignment" "custom_role" {
  principal_object_id = "22222222-2222-2222-2222-222222222222"
  resource_object_id  = "custom-api"
  app_role_id         = "99999999-9999-9999-9999-999999999999"
}

resource "azuread_app_role_assignment" "no_principal" {
  app_role_id = "1bfefb4e-e0b5-418b-a88f-73c46d2cc8e9"
}

resource "azuread_app_role_assignment" "no_role" {
  principal_object_id = local.plain
}

resource "azuread_app_role_assignment" "empty_role" {
  principal_object_id = "22222222-2222-2222-2222-222222222222"
}

resource "azurerm_role_assignment" "kv_ref" {
  scope                = azurerm_key_vault.kv.id
  role_definition_name = "Key Vault Secrets User"
  principal_id         = azuread_service_principal.literal_guid.object_id
}

resource "azurerm_role_assignment" "st_ref" {
  scope                = azurerm_storage_account.st.id
  role_definition_name = "Storage Blob Data Reader"
  principal_id         = azuread_service_principal.literal_guid.object_id
}

resource "azurerm_role_assignment" "ai_ref" {
  scope                = azurerm_cognitive_account.ai.id
  role_definition_name = "Cognitive Services OpenAI User"
  principal_id         = azuread_service_principal.literal_guid.object_id
}

resource "azurerm_role_assignment" "sb_ref" {
  scope                = azurerm_servicebus_namespace.sb.id
  role_definition_name = "Azure Service Bus Data Receiver"
  principal_id         = azuread_service_principal.literal_guid.object_id
}

resource "azurerm_role_assignment" "rg_ref" {
  scope                = azurerm_resource_group.rg.id
  role_definition_name = "Reader"
  principal_id         = azuread_service_principal.literal_guid.object_id
}

resource "azurerm_role_assignment" "no_principal" {
  scope                = azurerm_key_vault.kv.id
  role_definition_name = "Reader"
  principal_id         = local.loop_a
}

resource "azurerm_role_assignment" "no_role" {
  scope        = azurerm_key_vault.kv.id
  principal_id = "22222222-2222-2222-2222-222222222222"
}

resource "azurerm_key_vault_access_policy" "no_obj" {
  key_vault_id       = azurerm_key_vault.kv.id
  secret_permissions = ["Get"]
}

resource "azurerm_key_vault_access_policy" "bad_vault" {
  key_vault_id       = azurerm_storage_account.st.id
  object_id          = "22222222-2222-2222-2222-222222222222"
  secret_permissions = ["Get"]
}

resource "azurerm_key_vault_access_policy" "empty_perms" {
  key_vault_id       = azurerm_key_vault.kv.id
  object_id          = "22222222-2222-2222-2222-222222222222"
  secret_permissions = []
}
"""
    document = scan(write_tree(tmp_path / "edge", {"main.tf": tf}))
    edges = {(e["src"], e["kind"], e["dst"]) for e in document["edges"]}
    assert (
        "entra-app:tf.svc",
        "allows",
        "azure-permission:api-access:graph.microsoft.com:User.Read.All",
    ) in edges
    assert (
        "entra-app:11111111-1111-1111-1111-111111111111",
        "allows",
        "azure-permission:app-role:azuread_service_principal.graph_sp:Application.ReadWrite.All",
    ) in edges
    assert (
        "azure-permission:rbac:azurerm_storage_account:edgestorage:Storage Blob Data Reader",
        "allows",
        "host:edgestorage.blob.core.windows.net",
    ) in edges
    assert (
        "azure-permission:rbac:azurerm_cognitive_account:edge-ai:Cognitive Services OpenAI User",
        "allows",
        "host:cognitiveservices.azure.com",
    ) in edges
    assert (
        "azure-permission:rbac:azurerm_servicebus_namespace:edge-sb:Azure Service Bus Data Receiver",
        "allows",
        "host:edge-sb.servicebus.windows.net",
    ) in edges


def test_a_github_secret_for_a_scanned_repository_has_one_id_on_both_edges(tmp_path):
    made = (
        'resource "github_actions_secret" "s" {\n  repository = "app"\n  secret_name = "DB_PASSWORD"\n'
        "  plaintext_value = data.aws_secretsmanager_secret_version.db.secret_string\n}\n"
    )
    document = scan(
        write_tree(
            tmp_path / "tree",
            {
                "repos/app/.git/HEAD": "",
                "repos/app/app.py": "x = 1\n",
                "repos/infra/.git/HEAD": "",
                "repos/infra/main.tf": READS + made,
                "repos/infra/locals.tf": LOCALS,
            },
        )
    )

    ids = {node["id"] for node in document["nodes"]}
    (copy,) = [
        e
        for e in document["edges"]
        if e["kind"] == "copied-from" and e["src"].startswith("gh-secret:")
    ]
    (manages,) = [e for e in document["edges"] if e["dst"].startswith("gh-secret:")]
    assert copy["src"] == manages["dst"] == "gh-secret:repos/app:DB_PASSWORD"
    assert copy["src"] in ids


def test_entra_applications_of_two_modules_with_one_label_are_two_nodes(tmp_path):
    def module(name: str, scope: str) -> str:
        return (
            'resource "azuread_application" "this" {\n'
            f'  display_name = "{name}"\n'
            "  required_resource_access {\n"
            '    resource_app_id = "00000003-0000-0000-c000-000000000000"\n'
            f'    resource_access {{\n      id = "{scope}"\n      type = "Role"\n    }}\n'
            "  }\n}\n"
        )

    document = scan(
        write_tree(
            tmp_path / "t",
            {
                "billing/main.tf": module("billing", "19dbc75e-c2e2-444c-a770-ec69d8559fc7"),
                "web/main.tf": module("web", "df021288-bdef-4463-88db-98f22de89214"),
            },
        )
    )

    apps = {
        n["id"]: n["attrs"]["display_name"] for n in document["nodes"] if n["kind"] == "entra-app"
    }
    assert apps == {"entra-app:tf.billing/this": "billing", "entra-app:tf.web/this": "web"}
