"""Amazon ECS task definitions: each container's secret is a name bound to its entry.

By AWS's own pages (read 2026-11-30): `secrets` (CloudFormation's `Secrets`) is a list of `name`,
the variable the container sees, and `valueFrom`, a Secrets Manager secret's full ARN (with
`:json-key:version-stage:version-id`, each part optional) or a parameter's name or ARN.
"""

from __future__ import annotations

import json

from conftest import edges, node_ids, unresolved

from keylineage.scan import scan

ARN = "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/db-AbCdEf"

TASK = {
    "family": "api",
    "containerDefinitions": [
        {
            "name": "web",
            "secrets": [
                {"name": "DB_PASSWORD", "valueFrom": f"{ARN}:password::"},
                {"name": "DB_ALL", "valueFrom": ARN},
                {"name": "DB_OLD", "valueFrom": f"{ARN}::AWSPREVIOUS:"},
                {"name": "FLAGS", "valueFrom": "/prod/flags"},
            ],
        }
    ],
}

CFN = f"""
Resources:
  ApiTask:
    Type: AWS::ECS::TaskDefinition
    Properties:
      ContainerDefinitions:
        - Name: worker
          Secrets:
            - Name: QUEUE_TOKEN
              ValueFrom: "{ARN}:token::"
            - Name: COMPUTED
              ValueFrom: !Sub "arn:aws:secretsmanager:${{AWS::Region}}:123456789012:secret:x"
  Other:
    Type: Custom::LooksLikeATask
    Properties:
      ContainerDefinitions:
        - Name: decoy
          Secrets:
            - Name: NOT_A_TASK
              ValueFrom: /not/read
"""

INTRINSICS = """
Resources:
  DbSecret:
    Type: AWS::SecretsManager::Secret
    Properties:
      Name: prod/api
  TokenParam:
    Type: AWS::SSM::Parameter
  ApiTask:
    Type: AWS::ECS::TaskDefinition
    Properties:
      ContainerDefinitions:
        - Name: worker
          Secrets:
            - Name: REF
              ValueFrom: !Ref DbSecret
            - Name: IMPORTED
              ValueFrom: !ImportValue shared-api-key-arn
            - Name: ATTRIBUTE
              ValueFrom: !GetAtt TokenParam.Name
            - Name: PLAIN
              ValueFrom: /prod/flags
"""


def bound(document: dict) -> list[tuple[str, str, dict]]:
    return sorted(
        (e["name"], e["dst"], e["attrs"])
        for e in edges(document, "mentions")
        if e["evidence"][0]["reader"] == "ecs.task-definition"
    )


def test_a_task_definition_binds_each_secret_name_to_its_entry(tree):
    document = scan(
        tree(
            {
                "deploy/task.json": json.dumps(TASK, indent=2),
                "app/main.py": "import os\nos.environ['DB_PASSWORD']\nos.environ['FLAGS']\n",
            }
        )
    )

    base = {"container": "web", "family": "api"}
    assert bound(document) == [
        ("DB_ALL", f"aws-sm:{ARN}", {**base, "region": "us-east-1"}),
        ("DB_OLD", f"aws-sm:{ARN}", {**base, "region": "us-east-1", "version_stage": "AWSPREVIOUS"}),
        ("DB_PASSWORD", f"aws-sm:{ARN}#password", {**base, "region": "us-east-1"}),
        ("FLAGS", "aws-ssm:/prod/flags", base),
    ]  # fmt: skip
    # The ARN on the same line is not listed again as a bare mention.
    assert [e for e in edges(document, "mentions") if not e["name"]] == []
    # Code that reads the names joins them: they are bound, not "read by nothing bound".
    assert not [g for g in document["gaps"] if g["kind"] == "no-binding-read"]


def test_describe_task_definition_output_and_cloudformation(tree):
    document = scan(
        tree({"described.json": json.dumps({"taskDefinition": TASK}), "stack.yaml": CFN})
    )

    names = {name: (dst, attrs.get("family")) for name, dst, attrs in bound(document)}
    assert names["QUEUE_TOKEN"] == (f"aws-sm:{ARN}#token", "ApiTask")
    assert names["DB_PASSWORD"][1] == "api"
    assert "NOT_A_TASK" not in names  # only an AWS::ECS::TaskDefinition is read
    # The computed ARN: unresolved by this reader, and by the line reader that sees an ARN pattern.
    assert unresolved(document) == [
        ("stack.yaml", 11, "aws.secretsmanager-arn"),
        ("stack.yaml", 11, "ecs.task-definition"),
    ]


def test_what_cannot_be_told_is_unresolved(tree):
    task = {
        "containerDefinitions": [
            {
                "name": "c",
                "secrets": [
                    {"name": "BY_NAME", "valueFrom": "prod/db"},
                    {"name": "SSM_ARN", "valueFrom": "arn:aws:ssm:us-east-1:123456789012:parameter/a/b"},
                    {"name": "WILD", "valueFrom": "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/*"},
                    {"name": "ODD", "valueFrom": f"{ARN}:a b::"},
                    {"name": "bad name", "valueFrom": "/ok"},
                    {"name": "NONE"},
                    {"name": "SPACED", "valueFrom": "not a name"},
                    {"name": "TEMPLATED", "valueFrom": "arn:aws:secretsmanager:us-east-1:$ACCOUNT_ID:secret:x"},
                ],
            }
        ]
    }  # fmt: skip
    document = scan(tree({"task.json": json.dumps(task, indent=2)}))

    assert [name for name, _, _ in bound(document)] == ["BY_NAME"]  # a parameter's name
    reasons = sorted(
        u["reason"] for u in document["unresolved"] if u["reader"] == "ecs.task-definition"
    )
    assert reasons == sorted(
        [
            "a Parameter Store ARN: how it writes a name's leading slash is not documented",
            "a Secrets Manager ARN that is not one secret",
            "computed: a variable or a template in it",
            "a part after the secret's ARN is not plain",
            "the name or the value is computed, or not written",
            "the name or the value is computed, or not written",
            "the name or the value is computed, or not written",
        ]
    )


def test_an_intrinsic_in_valuefrom_is_not_read_as_its_argument(tree):
    # `!Ref DbSecret` holds a logical id, `!GetAtt TokenParam.Name` an attribute, `!ImportValue
    # shared-api-key-arn` an export name: none of them is the entry's written value, so binding
    # one would name a store entry the template holds nowhere.
    document = scan(tree({"stack.yaml": INTRINSICS}))

    assert [name for name, _, _ in bound(document)] == ["PLAIN"]
    assert node_ids(document, "aws-ssm") == ["aws-ssm:/prod/flags"]
    reasons = sorted(
        u["reason"] for u in document["unresolved"] if u["reader"] == "ecs.task-definition"
    )
    assert reasons == ["the name or the value is computed, or not written"] * 3


def test_a_file_that_names_no_container_definitions_is_not_read(tree):
    document = scan(
        tree({"other.json": json.dumps({"secrets": [{"name": "X", "valueFrom": "/x"}]})})
    )

    assert bound(document) == []


def test_a_lone_surrogate_in_a_name_does_not_abort_the_scan(tree):
    # `\ud83d` alone is no character a file can hold as UTF-8; the scan must still write its graph.
    root = tree(
        {
            "taskdef.json": '{"family": "a", "containerDefinitions": [{"name": "web", "secrets":'
            ' [{"name": "DB \\ud83d", "valueFrom": "/prod/db"}]}]}',
            "task.yaml": "family: a\ncontainerDefinitions:\n  - name: web\n    secrets:\n"
            '      - name: "DB \\ud83d"\n        valueFrom: /prod/db\n',
        }
    )
    document = scan(root)
    text = json.dumps(document, ensure_ascii=False)
    text.encode("utf-8")
    assert text.count("DB \ufffd") >= 2
