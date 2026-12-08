"""Transient literal configuration shape classification for ECS, App Service, Spring, Terraform, and K8s ConfigMap readers."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from conftest import write_tree

from keylineage.lines import LineIndex
from keylineage.model import Facts
from keylineage.readers import appsettings, terraform
from keylineage.readers.java import config as read_spring_config
from keylineage.scan import scan, to_json
from keylineage.ui import data as ui_data


def _nodes(document: dict) -> dict[str, dict]:
    return {n["id"]: n for n in document["nodes"]}


def _py_reads(*names: str) -> str:
    lines = ["import os", "def run():"]
    lines.extend(f'    _ = os.environ["{name}"]' for name in names)
    return "\n".join(lines) + "\n"


def _assert_no_plaintext(document: dict, *sentinels: str) -> None:
    dumped = json.dumps(document)
    for sentinel in sentinels:
        assert sentinel not in dumped, f"raw literal value leaked into graph JSON: {sentinel!r}"


# ---------------------------------------------------------------------------
# 1. Amazon ECS task definitions (readers/ecs.py)
# ---------------------------------------------------------------------------


def test_ecs_json_yaml_and_cloudformation_literal_shapes(tmp_path: Path):
    env_vars = [
        "AUTH_DOMAIN",
        "TOKEN_TTL",
        "OKTA_ISSUER",
        "DEPLOY_REGION",
        "DIAG_LEVEL",
        "MAX_RETRIES",
        "STRICT_MODE",
        "SECRET_LITERAL",
        "OPENAI_API_KEY",
        "DYN_DOLLAR_TOKEN",
        "DYN_PAREN_TOKEN",
        "HELM_TMPL_TOKEN",
        "EMPTY_TOKEN",
        "NULL_TOKEN",
        "CFN_REF_TOKEN",
        "CFN_SUB_TOKEN",
        "REAL_SECRET",
    ]
    plain_task = {
        "family": "web",
        "containerDefinitions": [
            {
                "name": "web",
                "environment": [
                    {"name": "AUTH_DOMAIN", "value": "acme.okta.com"},
                    {"name": "TOKEN_TTL", "value": "30s"},
                    {"name": "SECRET_LITERAL", "value": "ecs-secret-sentinel-991"},
                    {"name": "OPENAI_API_KEY", "value": "20"},
                    {"name": "DYN_DOLLAR_TOKEN", "value": "${RUNTIME_DOMAIN}"},
                    {"name": "DYN_PAREN_TOKEN", "value": "$(OTHER_VAR)"},
                    {"name": "HELM_TMPL_TOKEN", "value": "{{ .Values.domain }}"},
                    {"name": "EMPTY_TOKEN", "value": ""},
                ],
                "secrets": [
                    {
                        "name": "REAL_SECRET",
                        "valueFrom": "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/db-AbCdEf",
                    }
                ],
            }
        ],
    }
    wrapped_task = {
        "taskDefinition": {
            "family": "worker",
            "containerDefinitions": [
                {
                    "name": "worker",
                    "environment": [
                        {"name": "OKTA_ISSUER", "value": "https://auth.example.com"},
                        {"name": "DEPLOY_REGION", "value": "us-east-1"},
                    ],
                }
            ],
        }
    }
    cfn_yaml = """\
AWSTemplateFormatVersion: '2010-09-09'
Resources:
  AppTask:
    Type: AWS::ECS::TaskDefinition
    Properties:
      Family: cfn-app
      ContainerDefinitions:
        - Name: api
          Environment:
            - Name: DIAG_LEVEL
              Value: info
            - Name: MAX_RETRIES
              Value: 5
            - Name: STRICT_MODE
              Value: true
            - Name: NULL_TOKEN
              Value: null
            - Name: CFN_REF_TOKEN
              Value: !Ref AuthDomainParam
            - Name: CFN_SUB_TOKEN
              Value: !Sub "https://${Domain}"
"""
    root = write_tree(
        tmp_path,
        {
            "app.py": _py_reads(*env_vars),
            "ecs/web.json": json.dumps(plain_task, indent=2),
            "ecs/worker.json": json.dumps(wrapped_task, indent=2),
            "ecs/cfn.yaml": cfn_yaml,
        },
    )
    document = scan(root)
    nodes = _nodes(document)
    hidden = set(ui_data(document)["non_secrets"])

    for name in (
        "AUTH_DOMAIN",
        "TOKEN_TTL",
        "OKTA_ISSUER",
        "DEPLOY_REGION",
        "DIAG_LEVEL",
        "MAX_RETRIES",
        "STRICT_MODE",
    ):
        nid = f"env:.:{name}"
        assert nodes[nid]["attrs"].get("non_secret") == "yes", name
        assert nid in hidden, name

    for name in (
        "SECRET_LITERAL",
        "OPENAI_API_KEY",
        "DYN_DOLLAR_TOKEN",
        "DYN_PAREN_TOKEN",
        "HELM_TMPL_TOKEN",
        "EMPTY_TOKEN",
        "NULL_TOKEN",
        "CFN_REF_TOKEN",
        "CFN_SUB_TOKEN",
        "REAL_SECRET",
    ):
        nid = f"env:.:{name}"
        assert nodes[nid]["attrs"].get("non_secret") is None, name
        assert nid not in hidden, name

    assert not [u for u in document["unresolved"] if u["reader"] == "ecs.environment"]
    _assert_no_plaintext(
        document,
        "acme.okta.com",
        "ecs-secret-sentinel-991",
        "auth.example.com",
        "30s",
    )


# ---------------------------------------------------------------------------
# 2. Azure App Service settings (readers/appsettings.py)
# ---------------------------------------------------------------------------


def test_appsettings_bicep_and_arm_literal_shapes(tmp_path: Path):
    env_vars = [
        "BICEP_TOKEN_DOMAIN",
        "BICEP_TOKEN_TTL",
        "BICEP_TOKEN_NUM",
        "BICEP_CFG_TOKEN_ORIGIN",
        "ARM_TOKEN_DOMAIN",
        "ARM_CFG_TOKEN_REGION",
        "ARM_NESTED_TOKEN_LEVEL",
        "KV_SECRET_BICEP",
        "KV_SECRET_ARM",
        "APP_CFG_TOKEN",
        "ARM_EXPR_TOKEN",
        "BICEP_INTERP_TOKEN",
        "BICEP_CALL_TOKEN",
        "BICEP_SECRET_LIT",
        "OPENAI_API_KEY",
        "CONN_STR_TOKEN",
        "AUTH_CFG_TOKEN",
        "EMPTY_TOKEN",
    ]
    bicep = """\
param vaultName string
param envSuffix string

resource app 'Microsoft.Web/sites@2023-12-01' = {
  name: 'api'
  properties: {
    siteConfig: {
      appSettings: [
        {
          name: 'BICEP_TOKEN_DOMAIN'
          value: 'acme.okta.com'
        }
        {
          name: 'BICEP_TOKEN_TTL'
          value: '30s'
          slotSetting: true
        }
        {
          name: 'BICEP_TOKEN_NUM'
          value: 42
        }
        {
          name: 'KV_SECRET_BICEP'
          value: '@Microsoft.KeyVault(VaultName=kv-prod;SecretName=db-pass)'
        }
        {
          name: 'APP_CFG_TOKEN'
          value: '@Microsoft.AppConfiguration(Endpoint=https://cfg.azconfig.io;Key=auth)'
        }
        {
          name: 'BICEP_INTERP_TOKEN'
          value: 'https://${concat('sub', envSuffix)}.example.com'
        }
        {
          name: 'BICEP_CALL_TOKEN'
          value: kv.getSecret('api-token')
        }
        {
          name: 'BICEP_SECRET_LIT'
          value: 'bicep-secret-sentinel-442'
        }
        {
          name: 'OPENAI_API_KEY'
          value: '20'
        }
        {
          name: 'EMPTY_TOKEN'
          value: ''
        }
        {
          name: 'Logging:Level'
          value: 'info'
        }
      ]
    }
  }
}

resource appCfg 'Microsoft.Web/sites/config@2023-12-01' = {
  parent: app
  name: 'appsettings'
  properties: {
    BICEP_CFG_TOKEN_ORIGIN: 'https://login.example.com'
  }
}

resource connStrings 'Microsoft.Web/sites/config@2023-12-01' = {
  parent: app
  name: 'connectionstrings'
  properties: {
    CONN_STR_TOKEN: 'acme.okta.com'
  }
}
"""
    damaged_bicep = "appSettings: [ } { name: 'BROKEN', value: 'x' } ]\n"
    arm = {
        "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
        "resources": [
            {
                "type": "Microsoft.Web/sites",
                "name": "myApp",
                "properties": {
                    "siteConfig": {
                        "appSettings": [
                            {"name": "ARM_TOKEN_DOMAIN", "value": "tenant.okta.com"},
                            {
                                "name": "KV_SECRET_ARM",
                                "value": "@Microsoft.KeyVault(SecretUri=https://kv-prod.vault.azure.net/secrets/arm-key/)",
                            },
                            {"name": "ARM_EXPR_TOKEN", "value": "[parameters('authDomain')]"},
                        ]
                    }
                },
                "resources": [
                    {
                        "type": "config",
                        "name": "appsettings",
                        "properties": {
                            "ARM_NESTED_TOKEN_LEVEL": "debug",
                        },
                    },
                    {
                        "type": "config",
                        "name": "authsettings",
                        "properties": {
                            "AUTH_CFG_TOKEN": "acme.okta.com",
                        },
                    },
                ],
            },
            {
                "type": "Microsoft.Web/sites/config",
                "name": "myApp/appsettings",
                "properties": {
                    "ARM_CFG_TOKEN_REGION": "us-west-2",
                },
            },
        ],
    }
    root = write_tree(
        tmp_path,
        {
            "app.py": _py_reads(*env_vars),
            "infra/main.bicep": bicep,
            "infra/damaged.bicep": damaged_bicep,
            "infra/azuredeploy.json": json.dumps(arm, indent=2),
        },
    )
    document = scan(root)
    nodes = _nodes(document)
    hidden = set(ui_data(document)["non_secrets"])

    for name in (
        "BICEP_TOKEN_DOMAIN",
        "BICEP_TOKEN_TTL",
        "BICEP_TOKEN_NUM",
        "BICEP_CFG_TOKEN_ORIGIN",
        "ARM_TOKEN_DOMAIN",
        "ARM_CFG_TOKEN_REGION",
        "ARM_NESTED_TOKEN_LEVEL",
    ):
        nid = f"env:.:{name}"
        assert nodes[nid]["attrs"].get("non_secret") == "yes", name
        assert nid in hidden, name

    for name in (
        "KV_SECRET_BICEP",
        "KV_SECRET_ARM",
        "APP_CFG_TOKEN",
        "ARM_EXPR_TOKEN",
        "BICEP_INTERP_TOKEN",
        "BICEP_CALL_TOKEN",
        "BICEP_SECRET_LIT",
        "OPENAI_API_KEY",
        "CONN_STR_TOKEN",
        "AUTH_CFG_TOKEN",
        "EMPTY_TOKEN",
    ):
        nid = f"env:.:{name}"
        assert nodes[nid]["attrs"].get("non_secret") is None, name
        assert nid not in hidden, name

    assert not [u for u in document["unresolved"] if u["reader"] == "azure.app-setting-value"]
    _assert_no_plaintext(
        document,
        "acme.okta.com",
        "tenant.okta.com",
        "login.example.com",
        "bicep-secret-sentinel-442",
    )


# ---------------------------------------------------------------------------
# 3. Spring application.properties & application.yml (readers/java.py)
# ---------------------------------------------------------------------------


def test_spring_properties_and_yaml_literal_shapes(tmp_path: Path):
    env_vars = [
        "AUTH_DOMAIN",
        "TOKEN_TTL",
        "TOKEN_SENDER",
        "YAML_TOKEN_ORIGIN",
        "YAML_TOKEN_REGION",
        "YAML_TOKEN_RETRIES",
        "YAML_TOKEN_STRICT",
        "PLACEHOLDER_TOKEN",
        "SPEL_TOKEN",
        "CIPHER_TOKEN",
        "ENC_TOKEN",
        "VAULT_URI_TOKEN",
        "SM_URI_TOKEN",
        "CUSTOM_TAG_TOKEN",
        "SECRET_PROP",
        "OPENAI_API_KEY",
        "NULL_TOKEN",
        "EMPTY_TOKEN",
        "CONTINUED_TOKEN",
        "HELM_TOKEN",
    ]
    java_src = (
        "import org.springframework.core.env.Environment;\n"
        "public class App {\n"
        "    void init(Environment env) {\n"
        + "".join(f'        System.getenv("{n}");\n' for n in env_vars)
        + "    }\n}\n"
    )
    app_properties = """\
# Comment line with AUTH_DOMAIN=bad
! Bang comment
auth.domain = acme.okta.com
token-ttl: 30s
token.sender = alerts@example.com
placeholder.token = ${PLACEHOLDER_TOKEN:acme.okta.com}
spel.token = #{systemProperties['auth.domain']}
cipher.token = {cipher}spring-cipher-sentinel-777
enc.token = ENC(jasypt-sentinel-888)
vault.uri.token = vault://secret/app#token
sm.uri.token = sm://projects/p/secrets/s
secret.prop = spring-secret-sentinel-555
openai.api-key = 20
empty.token =
helm.token = {{ .Values.domain }}
continued.token = acme.okta.com \\
  extra.line = us-east-1
"""
    app_yaml = """\
yaml:
  token:
    origin: https://auth.example.com
    region: eu-west-1
    retries: 3
    strict: true
null:
  token: null
custom:
  tag:
    token: !vault acme.okta.com
---
# Second YAML document in multi-doc Spring file
list:
  items:
    - acme.okta.com
"""
    root = write_tree(
        tmp_path,
        {
            "src/App.java": java_src,
            "src/main/resources/application.properties": app_properties,
            "src/main/resources/application.yml": app_yaml,
        },
    )
    document = scan(root)
    nodes = _nodes(document)
    hidden = set(ui_data(document)["non_secrets"])

    for name in (
        "AUTH_DOMAIN",
        "TOKEN_TTL",
        "TOKEN_SENDER",
        "YAML_TOKEN_ORIGIN",
        "YAML_TOKEN_REGION",
        "YAML_TOKEN_RETRIES",
        "YAML_TOKEN_STRICT",
    ):
        nid = f"env:.:{name}"
        assert nodes[nid]["attrs"].get("non_secret") == "yes", name
        assert nid in hidden, name

    for name in (
        "PLACEHOLDER_TOKEN",
        "SPEL_TOKEN",
        "CIPHER_TOKEN",
        "ENC_TOKEN",
        "VAULT_URI_TOKEN",
        "SM_URI_TOKEN",
        "CUSTOM_TAG_TOKEN",
        "SECRET_PROP",
        "OPENAI_API_KEY",
        "NULL_TOKEN",
        "EMPTY_TOKEN",
        "CONTINUED_TOKEN",
        "HELM_TOKEN",
    ):
        nid = f"env:.:{name}"
        assert nodes[nid]["attrs"].get("non_secret") is None, name
        assert nid not in hidden, name

    _assert_no_plaintext(
        document,
        "acme.okta.com",
        "alerts@example.com",
        "auth.example.com",
        "spring-cipher-sentinel-777",
        "jasypt-sentinel-888",
        "spring-secret-sentinel-555",
    )


# ---------------------------------------------------------------------------
# 4. Terraform ECS & environment maps/blocks (readers/terraform.py)
# ---------------------------------------------------------------------------


def test_terraform_ecs_container_definitions_environment_shapes(tmp_path: Path):
    env_vars = [
        "ECS_JSON_TOKEN_DOMAIN",
        "ECS_HEREDOC_TOKEN_TTL",
        "ECS_FILE_TOKEN_ORIGIN",
        "ECS_SENSITIVE_TOKEN",
        "ECS_SENSITIVE_LIST_TOKEN",
        "ECS_SENSITIVE_ITEM_TOKEN",
        "ECS_NAMING_TOKEN",
        "ECS_SECRET_LIT",
        "OPENAI_API_KEY",
    ]
    tf_main = """\
variable "secret_domain" {
  type      = string
  default   = "acme.okta.com"
  sensitive = true
}

variable "secret_env_list" {
  type      = list(map(string))
  default   = [{ name = "ECS_SENSITIVE_LIST_TOKEN", value = "acme.okta.com" }]
  sensitive = true
}

variable "secret_env_item" {
  type      = map(string)
  default   = { name = "ECS_SENSITIVE_ITEM_TOKEN", value = "acme.okta.com" }
  sensitive = true
}

resource "aws_secretsmanager_secret" "tricky" {
  name = "acme.okta.com"
}

resource "aws_ecs_task_definition" "jsonenc" {
  family = "api"
  container_definitions = jsonencode([
    {
      name  = "api"
      image = "app:latest"
      environment = [
        { name = "ECS_JSON_TOKEN_DOMAIN", value = "acme.okta.com" },
        { name = "ECS_SENSITIVE_TOKEN", value = var.secret_domain },
        var.secret_env_item,
        { name = "ECS_NAMING_TOKEN", value = aws_secretsmanager_secret.tricky.arn },
        { name = "ECS_SECRET_LIT", value = "tf-ecs-secret-sentinel-111" },
        { name = "OPENAI_API_KEY", value = "20" },
      ]
    },
    {
      name        = "sidecar"
      image       = "sidecar:latest"
      environment = var.secret_env_list
    }
  ])
}

resource "aws_ecs_task_definition" "heredoc" {
  family = "worker"
  container_definitions = <<EOF
[
  {
    "name": "worker",
    "environment": [
      {"name": "ECS_HEREDOC_TOKEN_TTL", "value": "45s"}
    ]
  }
]
EOF
}

resource "aws_ecs_task_definition" "fromfile" {
  family                = "cron"
  container_definitions = file("task.json")
}
"""
    task_json = json.dumps(
        [
            {
                "name": "cron",
                "environment": [
                    {"name": "ECS_FILE_TOKEN_ORIGIN", "value": "https://cron.example.com"},
                ],
            }
        ],
        indent=2,
    )
    root = write_tree(
        tmp_path,
        {
            "app.py": _py_reads(*env_vars),
            "infra/main.tf": tf_main,
            "infra/task.json": task_json,
        },
    )
    document = scan(root)
    nodes = _nodes(document)
    hidden = set(ui_data(document)["non_secrets"])

    for name in ("ECS_JSON_TOKEN_DOMAIN", "ECS_HEREDOC_TOKEN_TTL", "ECS_FILE_TOKEN_ORIGIN"):
        nid = f"env:.:{name}"
        assert nodes[nid]["attrs"].get("non_secret") == "yes", name
        assert nid in hidden, name

    for name in (
        "ECS_SENSITIVE_TOKEN",
        "ECS_SENSITIVE_LIST_TOKEN",
        "ECS_SENSITIVE_ITEM_TOKEN",
        "ECS_NAMING_TOKEN",
        "ECS_SECRET_LIT",
        "OPENAI_API_KEY",
    ):
        nid = f"env:.:{name}"
        assert nodes[nid]["attrs"].get("non_secret") is None, name
        assert nid not in hidden, name

    # Verify Evidence text never contains raw values (only `<how>`)
    for edge in document["edges"]:
        if edge["kind"] == "set-in":
            for ev in edge["evidence"]:
                if ev["reader"] == "terraform.ecs-environment":
                    assert ev["text"].endswith(">")
                    assert "=<" in ev["text"]

    _assert_no_plaintext(
        document,
        "cron.example.com",
        "tf-ecs-secret-sentinel-111",
        "45s",
    )


def test_terraform_env_maps_blocks_merge_modules_and_safety_guards(tmp_path: Path):
    env_vars = [
        "LAMBDA_TOKEN_DOMAIN",
        "LAMBDA_MERGED_TOKEN_LEVEL",
        "LAMBDA_OVERRIDDEN_TOKEN",
        "APP_SVC_TOKEN_REGION",
        "APPRUNNER_TOKEN_TTL",
        "APPRUNNER_SECRET_TOKEN",
        "ACI_PLAIN_TOKEN_NUM",
        "ACI_SECURE_TOKEN",
        "CLOUDRUN_TOKEN_ORIGIN",
        "CLOUDRUN_SECRET_TOKEN",
        "CODEBUILD_TOKEN_FLAG",
        "CODEBUILD_SSM_TOKEN",
        "CODEBUILD_SM_TOKEN",
        "TF_CM_TOKEN_DOMAIN",
        "TF_CM_BINARY_TOKEN",
        "TF_K8S_SECRET_TOKEN",
        "MOD_PLAIN_TOKEN_DOMAIN",
        "MOD_SENSITIVE_TOKEN",
        "MOD_NAMING_TOKEN",
        "KV_REF_TOKEN",
        "APP_CFG_REF_TOKEN",
        "COMPUTED_COUNT_TOKEN_DOMAIN",
    ]
    root_tf = """\
locals {
  base_env = {
    LAMBDA_TOKEN_DOMAIN     = "acme.okta.com"
    LAMBDA_OVERRIDDEN_TOKEN = "30s"
  }
}

variable "dyn_count" {
  type = number
}

data "aws_ssm_parameter" "secret_param" {
  name = "/prod/secret/token"
}

resource "aws_secretsmanager_secret" "named_domain" {
  name = "tricky.okta.com"
}

resource "aws_lambda_function" "api" {
  function_name = "api"
  environment {
    variables = merge(local.base_env, {
      LAMBDA_MERGED_TOKEN_LEVEL = "info"
      LAMBDA_OVERRIDDEN_TOKEN   = data.aws_ssm_parameter.secret_param.value
    })
  }
}

resource "azurerm_linux_web_app" "web" {
  name = "web"
  app_settings = {
    APP_SVC_TOKEN_REGION = "us-east-1"
    KV_REF_TOKEN         = "@Microsoft.KeyVault(VaultName=kv-prod;SecretName=db)"
    APP_CFG_REF_TOKEN    = "@Microsoft.AppConfiguration(Endpoint=https://cfg.azconfig.io;Key=x)"
  }
}

resource "aws_apprunner_service" "runner" {
  service_name = "runner"
  source_configuration {
    image_repository {
      image_configuration {
        runtime_environment_variables = {
          APPRUNNER_TOKEN_TTL = "60s"
        }
        runtime_environment_secrets = {
          APPRUNNER_SECRET_TOKEN = "acme.okta.com"
        }
      }
    }
  }
}

resource "azurerm_container_group" "aci" {
  name = "aci"
  container {
    name = "app"
    environment_variables = {
      ACI_PLAIN_TOKEN_NUM = "8080"
    }
    secure_environment_variables = {
      ACI_SECURE_TOKEN = "acme.okta.com"
    }
  }
}

resource "google_cloud_run_v2_service" "run" {
  name = "run"
  template {
    containers {
      env {
        name  = "CLOUDRUN_TOKEN_ORIGIN"
        value = "https://run.example.com"
      }
      env {
        name  = "CLOUDRUN_SECRET_TOKEN"
        value = "acme.okta.com"
        value_source {
          secret_key_ref {
            secret  = "db-pass"
            version = "latest"
          }
        }
      }
    }
  }
}

resource "aws_codebuild_project" "cb" {
  name = "cb"
  environment {
    environment_variable {
      name  = "CODEBUILD_TOKEN_FLAG"
      value = "true"
      type  = "PLAINTEXT"
    }
    environment_variable {
      name  = "CODEBUILD_SSM_TOKEN"
      value = "acme.okta.com"
      type  = "PARAMETER_STORE"
    }
    environment_variable {
      name  = "CODEBUILD_SM_TOKEN"
      value = "acme.okta.com"
      type  = "SECRETS_MANAGER"
    }
  }
}

resource "kubernetes_config_map" "cfg" {
  metadata {
    name = "app-cfg"
  }
  data = {
    TF_CM_TOKEN_DOMAIN = "cm.example.com"
    "nginx.conf"       = "server {}"
  }
  binary_data = {
    TF_CM_BINARY_TOKEN = "acme.okta.com"
  }
}

resource "kubernetes_secret" "sec" {
  metadata {
    name = "app-sec"
  }
  data = {
    TF_K8S_SECRET_TOKEN = "acme.okta.com"
  }
}

resource "google_cloudfunctions_function" "counted" {
  count = var.dyn_count
  name  = "counted"
  environment_variables = {
    COMPUTED_COUNT_TOKEN_DOMAIN = "counted.example.com"
  }
}

module "svc" {
  source           = "./svc"
  plain_env        = { MOD_PLAIN_TOKEN_DOMAIN = "mod.example.com" }
  sensitive_domain = "acme.okta.com"
  secret_arn       = aws_secretsmanager_secret.named_domain.arn
}
"""
    child_tf = """\
variable "plain_env" {
  type = map(string)
}

variable "sensitive_domain" {
  type      = string
  sensitive = true
}

variable "secret_arn" {
  type = string
}

resource "google_cloudfunctions_function" "child" {
  name = "child"
  environment_variables = merge(var.plain_env, {
    MOD_SENSITIVE_TOKEN = var.sensitive_domain
    MOD_NAMING_TOKEN    = var.secret_arn
  })
}
"""
    root = write_tree(
        tmp_path,
        {
            "app.py": _py_reads(*env_vars),
            "infra/main.tf": root_tf,
            "infra/svc/main.tf": child_tf,
        },
    )
    document = scan(root)
    nodes = _nodes(document)
    hidden = set(ui_data(document)["non_secrets"])

    for name in (
        "LAMBDA_TOKEN_DOMAIN",
        "LAMBDA_MERGED_TOKEN_LEVEL",
        "APP_SVC_TOKEN_REGION",
        "APPRUNNER_TOKEN_TTL",
        "ACI_PLAIN_TOKEN_NUM",
        "CLOUDRUN_TOKEN_ORIGIN",
        "CODEBUILD_TOKEN_FLAG",
        "TF_CM_TOKEN_DOMAIN",
        "MOD_PLAIN_TOKEN_DOMAIN",
        "COMPUTED_COUNT_TOKEN_DOMAIN",
    ):
        nid = f"env:.:{name}"
        assert nodes[nid]["attrs"].get("non_secret") == "yes", name
        assert nid in hidden, name

    for name in (
        "LAMBDA_OVERRIDDEN_TOKEN",
        "APPRUNNER_SECRET_TOKEN",
        "ACI_SECURE_TOKEN",
        "CLOUDRUN_SECRET_TOKEN",
        "CODEBUILD_SSM_TOKEN",
        "CODEBUILD_SM_TOKEN",
        "TF_CM_BINARY_TOKEN",
        "TF_K8S_SECRET_TOKEN",
        "MOD_SENSITIVE_TOKEN",
        "MOD_NAMING_TOKEN",
        "KV_REF_TOKEN",
        "APP_CFG_REF_TOKEN",
    ):
        nid = f"env:.:{name}"
        assert nodes[nid]["attrs"].get("non_secret") is None, name
        assert nid not in hidden, name

    # Computed count on non-secret resource must NOT emit Unresolved
    assert not [
        u
        for u in document["unresolved"]
        if "counted" in u.get("text", "") or u["reader"] == "terraform.env"
    ]
    _assert_no_plaintext(
        document,
        "acme.okta.com",
        "run.example.com",
        "cm.example.com",
        "mod.example.com",
        "counted.example.com",
    )


# ---------------------------------------------------------------------------
# 5. Kubernetes ConfigMap & configMapKeyRef / configMapRef (readers/k8s.py)
# ---------------------------------------------------------------------------


def test_k8s_configmap_cross_file_both_orders_env_from_prefix_and_kustomize(tmp_path: Path):
    env_vars = [
        "FIRST_ORDER_TOKEN_DOMAIN",
        "SECOND_ORDER_TOKEN_TTL",
        "APP_FROM_TOKEN_ORIGIN",
        "BARE_FROM_TOKEN_REGION",
        "STANDALONE_TOKEN_LEVEL",
        "KUST_TOKEN_DOMAIN",
    ]
    # Order A: deployment sorts BEFORE configmap (`a-deploy.yaml` < `z-cm.yaml`)
    a_deploy = """\
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: app
spec:
  template:
    spec:
      containers:
        - name: web
          env:
            - name: FIRST_ORDER_TOKEN_DOMAIN
              valueFrom:
                configMapKeyRef:
                  name: app-cfg
                  key: auth.domain
          envFrom:
            - prefix: APP_
              configMapRef:
                name: app-cfg
            - configMapRef:
                name: bare-cfg
"""
    z_cm = """\
apiVersion: v1
kind: ConfigMap
metadata:
  name: app-cfg
  namespace: app
data:
  auth.domain: acme.okta.com
  FROM_TOKEN_ORIGIN: https://app.example.com
  nginx.conf: "server { listen 80; }"
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: bare-cfg
  namespace: app
data:
  BARE_FROM_TOKEN_REGION: us-east-1
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: standalone-cfg
  namespace: app
data:
  STANDALONE_TOKEN_LEVEL: info
"""
    # Order B: configmap (`a-cm.yaml`) sorts BEFORE deployment (`z-deploy.yaml`)
    a_cm = """\
apiVersion: v1
kind: ConfigMap
metadata:
  name: order-b-cfg
  namespace: app
data:
  ttl_key: 45s
"""
    z_deploy = """\
apiVersion: apps/v1
kind: Deployment
metadata:
  name: worker
  namespace: app
spec:
  template:
    spec:
      containers:
        - name: worker
          env:
            - name: SECOND_ORDER_TOKEN_TTL
              valueFrom:
                configMapKeyRef:
                  name: order-b-cfg
                  key: ttl_key
"""
    # Kustomize namespace override: neither manifest declares metadata.namespace
    kustomization = """\
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
namespace: team-a
resources:
  - deploy.yaml
  - cm.yaml
"""
    kust_deploy = """\
apiVersion: apps/v1
kind: Deployment
metadata:
  name: kust-app
spec:
  template:
    spec:
      containers:
        - name: app
          env:
            - name: KUST_TOKEN_DOMAIN
              valueFrom:
                configMapKeyRef:
                  name: kust-cfg
                  key: domain
"""
    kust_cm = """\
apiVersion: v1
kind: ConfigMap
metadata:
  name: kust-cfg
data:
  domain: kust.example.com
"""
    root = write_tree(
        tmp_path,
        {
            "app.py": _py_reads(*env_vars),
            "k8s/a-deploy.yaml": a_deploy,
            "k8s/z-cm.yaml": z_cm,
            "k8s/a-cm.yaml": a_cm,
            "k8s/z-deploy.yaml": z_deploy,
            "kust/kustomization.yaml": kustomization,
            "kust/deploy.yaml": kust_deploy,
            "kust/cm.yaml": kust_cm,
        },
    )
    document = scan(root)
    nodes = _nodes(document)
    hidden = set(ui_data(document)["non_secrets"])

    for name in env_vars:
        nid = f"env:.:{name}"
        assert nodes[nid]["attrs"].get("non_secret") == "yes", name
        assert nid in hidden, name

    _assert_no_plaintext(
        document,
        "acme.okta.com",
        "app.example.com",
        "kust.example.com",
        "45s",
    )


def test_k8s_configmap_safety_guards_cross_namespace_unseen_binary_avp_and_conflicts(
    tmp_path: Path,
):
    repo_a_vars = [
        "CROSS_NS_KEY_TOKEN",
        "CROSS_NS_FROM_TOKEN",
        "MISSING_KEY_TOKEN",
        "SHADOWED_KEY_TOKEN",
        "BINARY_ONLY_TOKEN",
        "CONFLICT_TOKEN",
        "SECRET_REF_TOKEN",
        "AVP_INLINE_TOKEN",
        "AVP_BARE_TOKEN",
        "HELM_VALUE_TOKEN",
        "NULL_CM_TOKEN",
        "SINK_TOKEN_DOMAIN",
        "REPO_A_TOKEN_DOMAIN",
    ]
    repo_a_py = (
        "import os\n"
        "from openai import OpenAI\n"
        "def run():\n"
        + "".join(f'    _ = os.environ["{n}"]\n' for n in repo_a_vars if n != "SINK_TOKEN_DOMAIN")
        + '    OpenAI(api_key=os.environ["SINK_TOKEN_DOMAIN"])\n'
    )
    manifests = """\
# Staging ConfigMap defines CROSS_NS_KEY_TOKEN and CROSS_NS_FROM_TOKEN as domains,
# but prod Deployment references unseen prod ConfigMap `shared-cfg` -> MUST NOT leak!
apiVersion: v1
kind: ConfigMap
metadata:
  name: shared-cfg
  namespace: staging
data:
  CROSS_NS_KEY_TOKEN: staging.okta.com
  CROSS_NS_FROM_TOKEN: staging.okta.com
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: prod-web
  namespace: prod
spec:
  template:
    spec:
      containers:
        - name: web
          env:
            - name: CROSS_NS_KEY_TOKEN
              valueFrom:
                configMapKeyRef:
                  name: shared-cfg
                  key: CROSS_NS_KEY_TOKEN
            - name: MISSING_KEY_TOKEN
              valueFrom:
                configMapKeyRef:
                  name: guard-cfg
                  key: nonexistent
            - name: SHADOWED_KEY_TOKEN
              valueFrom:
                configMapKeyRef:
                  name: guard-cfg
                  key: actual_secret_key
            - name: SECRET_REF_TOKEN
              valueFrom:
                secretKeyRef:
                  name: real-secret
                  key: secret_val
          envFrom:
            - configMapRef:
                name: shared-cfg
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: guard-cfg
  namespace: prod
data:
  actual_secret_key: cm-secret-sentinel-222
  SHADOWED_KEY_TOKEN: should-not-leak.okta.com
  CONFLICT_TOKEN: safe.okta.com
  AVP_INLINE_TOKEN: <path:secret/data/app#token>
  HELM_VALUE_TOKEN: "{{ .Values.domain }}"
  NULL_CM_TOKEN: null
  SINK_TOKEN_DOMAIN: sink.okta.com
  REPO_A_TOKEN_DOMAIN: repoa.okta.com
binaryData:
  BINARY_ONLY_TOKEN: YWNtZS5va3RhLmNvbQ==
---
# Conflicting second ConfigMap in the exact same (unit, namespace, name)
apiVersion: v1
kind: ConfigMap
metadata:
  name: guard-cfg
  namespace: prod
data:
  CONFLICT_TOKEN: cm-conflict-sentinel-333
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: avp-bare-cfg
  namespace: prod
  annotations:
    avp.kubernetes.io/path: secret/data/app
data:
  AVP_BARE_TOKEN: <db_password>
"""
    helm_cm = """\
apiVersion: v1
kind: ConfigMap
metadata:
  name: {{ include "app.fullname" . }}
{{- if .Values.enabled }}
data:
  AUTH_DOMAIN: acme.okta.com
{{- end }}
"""
    root = write_tree(
        tmp_path,
        {
            "repo-a/.git/HEAD": "ref: refs/heads/main\n",
            "repo-a/app.py": repo_a_py,
            "repo-a/k8s/manifests.yaml": manifests,
            "repo-a/chart/templates/configmap.yaml": helm_cm,
            "repo-b/.git/HEAD": "ref: refs/heads/main\n",
            "repo-b/app.py": _py_reads("REPO_A_TOKEN_DOMAIN"),
        },
    )
    document = scan(root)
    nodes = _nodes(document)
    hidden = set(ui_data(document)["non_secrets"])

    # Positive in repo-a only
    assert nodes["env:repo-a:REPO_A_TOKEN_DOMAIN"]["attrs"].get("non_secret") == "yes"
    assert "env:repo-a:REPO_A_TOKEN_DOMAIN" in hidden

    # Multi-repo isolation: repo-a's ConfigMap must NOT mark repo-b's env var non-secret
    assert nodes["env:repo-b:REPO_A_TOKEN_DOMAIN"]["attrs"].get("non_secret") is None
    assert "env:repo-b:REPO_A_TOKEN_DOMAIN" not in hidden

    # Every guarded / negative variable stays a secret
    for name in (
        "CROSS_NS_KEY_TOKEN",
        "CROSS_NS_FROM_TOKEN",
        "MISSING_KEY_TOKEN",
        "SHADOWED_KEY_TOKEN",
        "BINARY_ONLY_TOKEN",
        "CONFLICT_TOKEN",
        "SECRET_REF_TOKEN",
        "AVP_INLINE_TOKEN",
        "AVP_BARE_TOKEN",
        "HELM_VALUE_TOKEN",
        "NULL_CM_TOKEN",
        "SINK_TOKEN_DOMAIN",
    ):
        nid = f"env:repo-a:{name}"
        assert nodes[nid]["attrs"].get("non_secret") is None, name
        assert nid not in hidden, name

    # Helm-templated ConfigMap-only file emits no template-not-parsed note and no Unresolved
    assert not [
        n for n in document["notes"] if n["file"].endswith("chart/templates/configmap.yaml")
    ]
    assert not [
        u for u in document["unresolved"] if u["file"].endswith("chart/templates/configmap.yaml")
    ]

    _assert_no_plaintext(
        document,
        "staging.okta.com",
        "should-not-leak.okta.com",
        "cm-secret-sentinel-222",
        "cm-conflict-sentinel-333",
        "YWNtZS5va3RhLmNvbQ==",
        "sink.okta.com",
        "repoa.okta.com",
    )


def test_parallel_scan_with_all_five_readers_is_byte_identical_to_sequential(tmp_path: Path):
    env_vars = [
        "ECS_TOKEN_DOMAIN",
        "BICEP_TOKEN_TTL",
        "SPRING_TOKEN_REGION",
        "TF_TOKEN_ORIGIN",
        "CM_KEY_TOKEN_DOMAIN",
        "APP_CM_FROM_TOKEN_LEVEL",
        "CROSS_NS_TOKEN",
    ]
    root = write_tree(
        tmp_path,
        {
            "app.py": _py_reads(*env_vars),
            "ecs/task.json": json.dumps(
                {
                    "family": "api",
                    "containerDefinitions": [
                        {
                            "name": "api",
                            "environment": [{"name": "ECS_TOKEN_DOMAIN", "value": "ecs.okta.com"}],
                        }
                    ],
                }
            ),
            "infra/app.bicep": (
                "resource app 'Microsoft.Web/sites@2023-12-01' = {\n"
                "  name: 'api'\n"
                "  properties: {\n"
                "    siteConfig: {\n"
                "      appSettings: [\n"
                "        { name: 'BICEP_TOKEN_TTL', value: '30s' }\n"
                "      ]\n"
                "    }\n"
                "  }\n"
                "}\n"
            ),
            "src/main/resources/application.properties": "spring.token.region = us-east-1\n",
            "infra/main.tf": (
                'resource "aws_lambda_function" "fn" {\n'
                '  function_name = "fn"\n'
                "  environment {\n"
                "    variables = {\n"
                '      TF_TOKEN_ORIGIN = "https://tf.example.com"\n'
                "    }\n"
                "  }\n"
                "}\n"
            ),
            "k8s/a-deploy.yaml": (
                "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n  namespace: prod\n"
                "spec:\n  template:\n    spec:\n      containers:\n        - name: web\n"
                "          env:\n"
                "            - name: CM_KEY_TOKEN_DOMAIN\n"
                "              valueFrom:\n                configMapKeyRef:\n"
                "                  name: app-cfg\n                  key: domain\n"
                "            - name: CROSS_NS_TOKEN\n"
                "              valueFrom:\n                configMapKeyRef:\n"
                "                  name: shared-cfg\n                  key: CROSS_NS_TOKEN\n"
                "          envFrom:\n"
                "            - prefix: APP_\n"
                "              configMapRef:\n                name: app-cfg\n"
            ),
            "k8s/z-cm.yaml": (
                "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: app-cfg\n  namespace: prod\n"
                "data:\n  domain: prod.okta.com\n  CM_FROM_TOKEN_LEVEL: info\n---\n"
                "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: shared-cfg\n  namespace: staging\n"
                "data:\n  CROSS_NS_TOKEN: staging.okta.com\n"
            ),
        },
    )
    seq_doc = scan(root, jobs=1)
    par_doc = scan(root, jobs=2)
    assert to_json(par_doc) == to_json(seq_doc)

    nodes = _nodes(par_doc)
    for name in (
        "ECS_TOKEN_DOMAIN",
        "BICEP_TOKEN_TTL",
        "SPRING_TOKEN_REGION",
        "TF_TOKEN_ORIGIN",
        "CM_KEY_TOKEN_DOMAIN",
        "APP_CM_FROM_TOKEN_LEVEL",
    ):
        assert nodes[f"env:.:{name}"]["attrs"].get("non_secret") == "yes", name
    assert nodes["env:.:CROSS_NS_TOKEN"]["attrs"].get("non_secret") is None


# ---------------------------------------------------------------------------
# 7. Branch & edge-case coverage for appsettings, java, k8s, and terraform
# ---------------------------------------------------------------------------


def test_appsettings_yaml_and_bicep_edge_cases(tmp_path: Path):
    deep_interp = (
        "'" + "".join("${'" for _ in range(34)) + "x" + "".join("'}" for _ in range(34)) + "'"
    )
    deep_braces = "".join("{a:" for _ in range(34)) + "1" + "".join("}" for _ in range(34))
    json_arm = json.dumps(
        {
            "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
            "resources": [
                {
                    "type": "Microsoft.Web/sites",
                    "name": "web",
                    "properties": {
                        "siteConfig": {
                            "appSettings": [
                                "not-a-mapping",
                                {"name": "MISSING_VALUE"},
                                {"name": "EXTRA_KEY", "value": "ok", "extra": 1},
                                {"name": "NULL_VAL", "value": None},
                                {"name": "HELM_TMPL", "value": "{{ .Values.foo }}"},
                                {"name": "VALID_YAML_PAIR", "value": "acme.okta.com"},
                            ]
                        }
                    },
                    "resources": [
                        {
                            "type": "config",
                            "name": "appsettings",
                            "properties": {
                                "NESTED_PROP": {"a": 1},
                                "NULL_PROP": None,
                                "VALID_CFG_PROP": "us-east-1",
                            },
                        }
                    ],
                }
            ],
        }
    )
    bicep_edge = f"""\
// appSettings: [ {{ name: 'COMMENTED_OUT', value: 'ignored' }} ]
param myParam string
var arr = ['one']

resource app 'Microsoft.Web/sites@2023-12-01' = {{
  name: 'app'
  properties: {{
    siteConfig: {{
      appSettings: [
        /* block comment */
        notAnObject
        {{ name: 'ESCAPED_QUOTE', value: 'it\\'s ok' }}
        {{ name: 'MULTILINE_STR', value: '''line1
line2''' }}
        {{ name: 'DEEP_INTERP', value: {deep_interp} }}
        {{ name: 'DEEP_BRACES', value: {deep_braces} }}
        {{ name: 'BLOCK_IN_EXPR', value: myParam /* block */ }}
        {{ name: 'LINE_CMT_IN_EXPR', value: myParam // line
        }}
        {{ name: 'PAREN_LINE_CMT', value: concat(
          // comment inside parens
          'a', {{ k: 'v' }}, arr[0]) }}
        {{ name: 'INDEX_EXPR', value: arr[0] }}
        {{ name: 'END_EXPR', value: myParam}}
        {{ name: 'HELM_BICEP', value: '{{{{ .Values.x }}}}' }}
        {{ name: 'EMPTY_BICEP_OBJ' }}
        {{}}
        {{ 'unclosed_key
          : 'v' }}
        {{ name: 'NO_COLON', badkey }}
        {{ name: 'UNCLOSED_VAL', value: }}
        {{ name: 'VALID_ARR', value: [1, 2] }}
        {{ name: 'NESTED_BRACE_VAL', value: {{ a: 1 }} }}
        {{ name: 'not-an-env', value: myParam }}
        {{ name: 'EXPR_COMMA', value: , }}
        {{ name: 'BICEP_LITERAL', value: '30s' }}
      ]
    }}
  }}
}}

resource cfgUnclosedArr 'Microsoft.Web/sites/config@2022-03-01' = {{
  name: 'appsettings'
  properties: {{
    UNCLOSED_ARR: [1, 2
  }}
}}

resource cfgEmpty 'Microsoft.Web/sites/config@2022-03-01' = {{
  name: 'appsettings'
}}

resource cfgBadProps 'Microsoft.Web/sites/config@2022-03-01' = {{
  name: 'appsettings'
  properties: {{
    123bad
  }}
}}

resource cfgMixed 'Microsoft.Web/sites/config@2022-03-01' = {{
  name: 'appsettings'
  properties: {{
    /* comment */
    'QUOTED_CFG': 'quoted.okta.com'
    NESTED_CFG: {{ a: 1 }}
    DYN_CFG: myParam
    PLAIN_CFG: 'prod.okta.com'
  }}
}}

resource appEmptyArr 'Microsoft.Web/sites@2023-12-01' = {{
  properties: {{
    siteConfig: {{
      appSettings: []
    }}
  }}
}}

resource appUnclosedObj 'Microsoft.Web/sites@2023-12-01' = {{
  properties: {{
    siteConfig: {{
      appSettings: [ {{ name: 'UNCLOSED_OBJ' ]
    }}
  }}
}}

resource cfgUnclosed 'Microsoft.Web/sites/config@2022-03-01' = {{
  name: 'appsettings'
  properties: {{
    appSettings: [ {{ name: 'UNCLOSED_INTERP', value: 'foo${{bar
"""
    bicep_eof_str = """\
resource app2 'Microsoft.Web/sites@2023-12-01' = {
  properties: {
    siteConfig: {
      appSettings: [ { name: 'EOF_STR', value: 'unclosed_eof"""
    root = write_tree(
        tmp_path,
        {
            "app.py": _py_reads(
                "VALID_YAML_PAIR",
                "VALID_CFG_PROP",
                "ESCAPED_QUOTE",
                "BICEP_LITERAL",
                "PLAIN_CFG",
                "DYN_CFG",
                "HELM_TMPL",
                "HELM_BICEP",
            ),
            "infra/template.json": json_arm,
            "infra/main.bicep": bicep_edge,
            "infra/eof.bicep": bicep_eof_str,
        },
    )
    doc = scan(root)
    nodes = _nodes(doc)
    assert nodes["env:.:VALID_YAML_PAIR"]["attrs"].get("non_secret") == "yes"
    assert nodes["env:.:VALID_CFG_PROP"]["attrs"].get("non_secret") == "yes"
    assert nodes["env:.:BICEP_LITERAL"]["attrs"].get("non_secret") == "yes"
    assert nodes["env:.:PLAIN_CFG"]["attrs"].get("non_secret") == "yes"
    assert nodes["env:.:DYN_CFG"]["attrs"].get("non_secret") is None
    assert nodes["env:.:HELM_TMPL"]["attrs"].get("non_secret") is None


def test_java_spring_places_edge_cases(tmp_path: Path):
    # Calling config() on a non-.properties/.yml/.yaml extension covers the exit branch.
    facts = Facts()
    read_spring_config("application.conf", "FOO = bar\n", ".", facts, LineIndex("FOO = bar\n"))

    props = (
        "app.key\\=part=us-east-1\n"
        "line_without_separator\n"
        "=empty_key_ignored\n"
        "123bad=ignored\n"
        "app.valid.host=acme.okta.com\n"
    )
    yaml_list_root = "- just-a-list-item\n"
    deep_yaml = "a:\n" + "".join("  " * i + "b:\n" for i in range(1, 70)) + "  " * 70 + "c: val\n"
    root = write_tree(
        tmp_path,
        {
            "app.py": _py_reads("APP_KEY=PART", "APP_VALID_HOST"),
            "src/main/resources/application.properties": props,
            "src/main/resources/application-list.yml": yaml_list_root,
            "src/main/resources/application-deep.yaml": deep_yaml,
        },
    )
    doc = scan(root)
    nodes = _nodes(doc)
    assert nodes["env:.:APP_VALID_HOST"]["attrs"].get("non_secret") == "yes"


def test_k8s_configmap_and_env_edge_cases(tmp_path: Path):
    manifest = """\
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: prod
spec:
  template:
    spec:
      containers:
        - name: web
          env:
            - name: "{{ .Values.templatedEnv }}"
              valueFrom:
                configMapKeyRef:
                  name: app-cfg
                  key: domain
            - name: TEMPLATED_CM_REF
              valueFrom:
                configMapKeyRef:
                  name: "{{ .Values.cmName }}"
                  key: domain
          envFrom:
            - prefix: ONLY_PREFIX_
            - prefix: bad-prefix
              configMapRef:
                name: app-cfg
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: "{{ .Release.Name }}-cm"
  namespace: prod
data:
  FOO: bar
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: bad-ns-cm
  namespace: "{{ .Release.Namespace }}"
data:
  FOO: bar
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: app-cfg
  namespace: prod
data:
  "bad key!": ignored
  domain: prod.okta.com
"""
    root = write_tree(
        tmp_path,
        {
            "app.py": _py_reads("TEMPLATED_CM_REF"),
            "k8s/deploy.yaml": manifest,
        },
    )
    doc = scan(root)
    nodes = _nodes(doc)
    assert nodes["env:.:TEMPLATED_CM_REF"]["attrs"].get("non_secret") is None


def test_terraform_literal_shapes_edge_cases(tmp_path: Path):
    deep_locals = (
        "\n".join(f"  d{i} = local.d{i + 1}" for i in range(28))
        + "\n  d28 = local.d29_obj"
        + '\n  d29_obj = { "k" = "v" }'
    )
    deep_str_locals = (
        "\n".join(f'  ds{i} = "${{local.ds{i + 1}}}"' for i in range(34)) + '\n  ds34 = "end"'
    )
    big_tuple = "[" + ", ".join(str(i) for i in range(1025)) + "]"
    big_map = "{\n" + "\n".join(f'    K{i} = "{i}"' for i in range(1025)) + "\n  }"
    deep_tomap = (
        "".join("tomap(" for _ in range(34))
        + '{ DEEP_MAP = "1" }'
        + "".join(")" for _ in range(34))
    )
    deep_blocks = "".join("  " * i + "nested {\n" for i in range(1, 19)) + "".join(
        "  " * i + "}\n" for i in range(18, 0, -1)
    )
    s600 = "a" * 600
    heredoc_json = json.dumps(
        [
            {
                "name": "web",
                "environment": [
                    "not-a-dict",
                    {"name": "bad-name", "value": "x"},
                    {"name": "NULL_JSON", "value": None},
                    {"name": "OBJ_JSON", "value": {}},
                    {"name": "PLAIN_JSON", "value": "acme.okta.com"},
                ],
            }
        ]
    )
    main_tf = f"""\
variable "unknown" {{}}
variable "cond" {{ default = true }}
variable "sens_map" {{ sensitive = true }}
variable "unset_map" {{}}

locals {{
{deep_locals}
{deep_str_locals}
  nested = {{ a = {{ b = "ok" }} }}
  arr = ["first"]
  s600 = "{s600}"
  obj_unk = {{ a = var.unknown }}
}}

resource "aws_ecs_task_definition" "jsonenc" {{
  family = "jsonenc"
  container_definitions = jsonencode([
    {{
      name = "app"
      environment = [
        {{ name = "ONLY_NAME" }},
        {{ name = var.unknown, value = "x" }},
        {{ name = "bad-name", value = "x" }}
      ]
    }}
  ])
}}

resource "aws_ecs_task_definition" "heredoc" {{
  family = "heredoc"
  container_definitions = <<EOF
{heredoc_json}
EOF
}}

resource "aws_lambda_function" "empty_res" {{}}

resource "aws_lambda_function" "values_edge" {{
  function_name = "values-edge"
  lifecycle {{
    create_before_destroy = true
  }}
  empty_sub {{}}
  environment {{
    variables = {{
      HELM_VAR = "{{{{ .Values.x }}}}"
      EMPTY_VAR = ""
      INT_VAR = 42
      FLOAT_VAR = 3.14
      BOOL_VAR = true
      COND_VAR = true ? "yes" : "no"
      COND_UNK = var.unknown ? "a" : "b"
      BIG_TUPLE = {big_tuple}
      OBJ_UNK_VAL = local.obj_unk.a
      EACH_BARE = each[0]
      EACH_NO_FE = each.key
      MISSING_LOCAL = local.does_not_exist
      NESTED_ATTR = local.nested.a.b
      MISSING_CHAIN = local.obj_unk.a.b
      ARR_IDX = local.arr[0]
      DICT_IDX = local.nested["a"]["b"]
      BAD_IDX = local.arr["bad"]
      SPLAT_EXPR = local.arr[*]
      BIN_OP = 1 + 2
      STR_DEEP = "${{local.ds0}}"
      VAL_DEEP = local.d0
      VAL_DEEP_STR = {{ a = {{ ("${{local.ds0}}") = "x" }} }}
      STR_ESC = "line1\\nline2"
      STR_UNK = "pre-${{var.unknown}}"
      STR_DIRECTIVE = "%{{if true}}a%{{endif}}"
      STR_LONG = "${{local.s600}}${{local.s600}}"
    }}
  }}
}}

resource "aws_lambda_function" "maps_edge" {{
  environment {{
    variables = {deep_tomap}
  }}
}}

resource "aws_lambda_function" "big_map_res" {{
  environment {{
    variables = {big_map}
  }}
}}

resource "aws_lambda_function" "tomap_res" {{
  environment {{
    variables = tomap({{ TOMAP_K = "prod.okta.com" }})
  }}
}}

resource "aws_lambda_function" "empty_merge_res" {{
  environment {{
    variables = merge()
  }}
}}

resource "aws_lambda_function" "cond_map_true" {{
  environment {{
    variables = var.cond ? {{ COND_M = "prod.okta.com" }} : {{ COND_M2 = "prod.okta.com" }}
  }}
}}

resource "aws_lambda_function" "cond_map_unk" {{
  environment {{
    variables = var.unknown ? {{ A = "1" }} : {{ B = "2" }}
  }}
}}

resource "aws_lambda_function" "data_map" {{
  environment {{
    variables = data.aws_ssm_parameter.foo
  }}
}}

resource "aws_lambda_function" "sens_map_res" {{
  environment {{
    variables = var.sens_map
  }}
}}

resource "aws_lambda_function" "unset_map_res" {{
  environment {{
    variables = var.unset_map
  }}
}}

resource "google_cloud_run_v2_service" "nested_edge" {{
  template {{
    containers {{
      dynamic "env" {{
        for_each = []
        content {{}}
      }}
      env {{
        name = var.unknown
        value = "1"
      }}
      env {{
        name = "bad-name"
        value = "1"
      }}
    }}
  }}
{deep_blocks}
}}

resource "aws_codebuild_project" "cb_edge" {{
  environment {{
    environment_variable {{
      name = "CB_PLAIN"
      value = "us-east-1"
    }}
    environment_variable {{
      name = "CB_NO_VAL"
    }}
    environment_variable {{
      name = var.unknown
      value = "1"
    }}
  }}
}}

module "mod_edge" {{
  source = "./mod"
  non_dict_var = "not-a-dict"
  mixed_dict = {{
    "bad-key" = "x"
    GOOD_MOD_KEY = "prod.okta.com"
  }}
  env_list = [
    "not-a-dict",
    {{ name = "MOD_ECS_ENV", value = "prod.okta.com" }}
  ]
}}
"""
    mod_tf = """\
variable "non_dict_var" {}
variable "mixed_dict" {}
variable "env_list" {}

resource "aws_ecs_task_definition" "m_ecs" {
  family = "m-ecs"
  container_definitions = jsonencode([
    {
      name = "m"
      environment = var.env_list
    }
  ])
}

resource "aws_lambda_function" "m1" {
  environment {
    variables = var.non_dict_var
  }
}

resource "aws_lambda_function" "m2" {
  environment {
    variables = var.mixed_dict
  }
}
"""
    root = write_tree(
        tmp_path,
        {
            "app.py": _py_reads(
                "MOD_ECS_ENV",
                "PLAIN_JSON",
                "TOMAP_K",
                "COND_M",
                "CB_PLAIN",
                "GOOD_MOD_KEY",
                "EMPTY_VAR",
                "HELM_VAR",
            ),
            "main.tf": main_tf,
            "mod/main.tf": mod_tf,
        },
    )
    doc = scan(root)
    nodes = _nodes(doc)
    assert nodes["env:.:MOD_ECS_ENV"]["attrs"].get("non_secret") == "yes"
    assert nodes["env:.:PLAIN_JSON"]["attrs"].get("non_secret") == "yes"
    assert nodes["env:.:TOMAP_K"]["attrs"].get("non_secret") == "yes"
    assert nodes["env:.:COND_M"]["attrs"].get("non_secret") == "yes"
    assert nodes["env:.:CB_PLAIN"]["attrs"].get("non_secret") == "yes"
    assert nodes["env:.:EMPTY_VAR"]["attrs"].get("non_secret") is None
    assert nodes["env:.:HELM_VAR"]["attrs"].get("non_secret") is None


def test_appsettings_and_terraform_reader_edge_branches(tmp_path: Path):
    # appsettings.py: _scan_bicep_balanced depth/bounds guard & _parse_bicep_object malformed cases
    assert appsettings._scan_bicep_balanced("{}", 0, 2, "{", "}", depth=33) == -1
    assert appsettings._parse_bicep_object("a: {", 0, 4) is None
    assert appsettings._parse_bicep_object("a: }", 0, 4) is None

    # terraform.py: _env_value unknown collection inner type & comment inside nested sub-block
    fake_collection = SimpleNamespace(
        type="collection_value",
        named_children=[SimpleNamespace(type="other", named_children=[])],
    )
    fake_values = SimpleNamespace(instance={}, module=SimpleNamespace(sensitive=set()))
    assert terraform._env_value(fake_values, b"", fake_collection) is None

    tf_comment_in_block = """\
resource "google_cloud_run_v2_service" "svc" {
  template {
    containers {
      env {
        name = "APP_DOMAIN"
        # comment inside nested block (item.type != attribute/block)
        value = "prod.okta.com"
      }
    }
  }
}
"""
    root = write_tree(
        tmp_path,
        {
            "app.py": _py_reads("APP_DOMAIN"),
            "main.tf": tf_comment_in_block,
        },
    )
    doc = scan(root)
    assert _nodes(doc)["env:.:APP_DOMAIN"]["attrs"].get("non_secret") == "yes"
