"""A store's own tool in a script: the entry `aws secretsmanager get-secret-value`, `vault kv get` and their kin read is a reference."""

from __future__ import annotations

import pytest
from conftest import write_tree
from test_gcp import gcloud, probed  # noqa: F401  (the stand-in gcloud and a probe of it)

from keylineage.gcp_probe import load
from keylineage.scan import scan, to_json


def reads(script: str, tmp_path) -> tuple[dict[str, list[int]], list[tuple[int, str, str]]]:
    document = scan(write_tree(tmp_path / "t", {"fetch.sh": script}))
    found = {
        e["dst"]: [x["line"] for x in e["evidence"]]
        for e in document["edges"]
        if e["kind"] == "reads" and not e["dst"].startswith("env:")
    }
    return found, [
        (u["line"], u["reason"], u["text"])
        for u in document["unresolved"]
        if u["reader"] == "shell.store-read"
    ]


@pytest.mark.parametrize(
    ("command", "entries"),
    [
        (
            "aws secretsmanager get-secret-value --secret-id prod/db --query SecretString --output text",
            ["aws-sm:prod/db"],
        ),
        (
            'aws secretsmanager get-secret-value --secret-id="arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/api-AbCdEf"',
            ["aws-sm:arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/api-AbCdEf"],
        ),
        (
            "aws --region eu-west-1 secretsmanager describe-secret --secret-id prod/db",
            ["aws-sm:prod/db"],
        ),
        ("aws ssm get-parameter --name /app/key:3 --with-decryption", ["aws-ssm:/app/key"]),
        (
            "aws ssm get-parameters --names /app/a /app/b --with-decryption --query Parameters",
            ["aws-ssm:/app/a", "aws-ssm:/app/b"],
        ),
        ("vault kv get -mount=secret -field=token app/ci", ["vault:[secret]app/ci#token"]),
        ("vault kv get --mount secret app/ci", ["vault:[secret]app/ci"]),
        ("vault kv get -format=json secret/app/db", ["vault:[]secret/app/db"]),
        ("vault read -field=password /secret/data/legacy/", ["vault:secret/data/legacy#password"]),
        (
            "gcloud secrets versions access latest --secret=api-key --project=example-project",
            ["gcp-sm:example-project/api-key"],
        ),
        ("gcloud secrets versions access 3 --secret api-key", ["gcp-sm:api-key"]),
        (
            "gcloud secrets versions access projects/example-project/secrets/whole/versions/3",
            ["gcp-sm:example-project/whole"],
        ),
        (
            "gcloud secrets describe api-key --project example-project",
            ["gcp-sm:example-project/api-key"],
        ),
        (
            "az keyvault secret show --vault-name KV-Prod --name openai-key --query value -o tsv",
            ["azure-kv:kv-prod/openai-key"],
        ),
        (
            "az keyvault secret show -n openai-key --vault-name kv-prod",
            ["azure-kv:kv-prod/openai-key"],
        ),
        (
            "az keyvault secret download --id https://kv-prod.vault.azure.net/secrets/by-id/ --file out",
            ["azure-kv:kv-prod/by-id"],
        ),
        (
            "databricks secrets get-secret ml OPENAI_API_KEY --profile ws",
            ["databricks:ml/OPENAI_API_KEY"],
        ),
        (
            "TOKEN=$(vault kv get -mount=secret -field=token app/nested)",
            ["vault:[secret]app/nested#token"],
        ),
    ],
)
def test_each_store_tool_s_read_is_a_reference_to_its_entry(tmp_path, command, entries):
    found, unresolved = reads(f"#!/bin/sh\n{command}\n", tmp_path)
    assert sorted(found) == sorted(entries) and unresolved == []
    assert all(lines == [2] for lines in found.values())


@pytest.mark.parametrize(
    ("command", "reason", "text"),
    [
        (
            'aws secretsmanager get-secret-value --secret-id "$SECRET_ID"',
            "the secret id is computed",
            "aws secretsmanager get-secret-value",
        ),
        (
            "aws secretsmanager get-secret-value --query SecretString",
            "no secret id is written plainly",
            "aws secretsmanager get-secret-value",
        ),
        (
            "aws secretsmanager get-secret-value --secret-id file:///etc/passwd",
            "no secret id is written plainly",
            "aws secretsmanager get-secret-value --secret-id=file:///etc/passwd",
        ),
        (
            'aws ssm get-parameters --names /app/a "$OTHER"',
            "a parameter's name is computed",
            "aws ssm get-parameters --names=/app/a",
        ),
        (
            "aws ssm get-parameter --with-decryption",
            "no parameter is named plainly",
            "aws ssm get-parameter",
        ),
        (
            'vault kv get -mount=secret "$PATH_TO"',
            "the path is computed",
            "vault kv get -mount=secret",
        ),
        (
            "vault kv get -mount=secret ../up",
            "no path is written plainly",
            "vault kv get ../up -mount=secret",
        ),
        ("vault kv get -field=x", "no path is written plainly", "vault kv get -field=x"),
        (
            "vault kv get -mount=bad,mount app/x",
            "no path is written plainly",
            "vault kv get app/x -mount=bad,mount",
        ),
        (
            'gcloud secrets versions access latest --secret="$NAME"',
            "the secret is computed",
            "gcloud secrets versions access latest",
        ),
        # In a script, `$PROJECT_ID` is the shell's to expand: a name computed, not Cloud Build's project.
        (
            "gcloud secrets versions access projects/$PROJECT_ID/secrets/built/versions/latest",
            "the secret is computed",
            "gcloud secrets versions access",
        ),
        (
            "gcloud secrets versions access latest --secret=api-key --project=Bad_Project",
            "no secret is named plainly",
            "gcloud secrets versions access latest --secret=api-key --project=Bad_Project",
        ),
        (
            "gcloud secrets versions access latest",
            "no secret is named plainly",
            "gcloud secrets versions access latest",
        ),
        (
            'az keyvault secret show --vault-name "$VAULT" --name k',
            "the secret is computed",
            "az keyvault secret show --name=k",
        ),
        (
            "az keyvault secret show --id https://example.com/x",
            "the secret's id is not a Key Vault URI",
            "az keyvault secret show --id=https://example.com/x",
        ),
        (
            "az keyvault secret show --vault-name kv-prod",
            "no vault and secret are named plainly",
            "az keyvault secret show --vault-name=kv-prod",
        ),
        (
            "az keyvault secret show --vault-name x --name k",
            "no vault and secret are named plainly",
            "az keyvault secret show --vault-name=x --name=k",
        ),
        (
            'databricks secrets get-secret ml "$KEY"',
            "the scope or the key is computed",
            "databricks secrets get-secret ml",
        ),
        (
            "databricks secrets get-secret ml",
            "no scope and key are named plainly",
            "databricks secrets get-secret ml",
        ),
    ],
)
def test_a_read_whose_entry_cannot_be_told_is_unresolved_with_why(tmp_path, command, reason, text):
    """The entry is read by the tool, its operation and the words naming it: another argument of the command is not read."""
    found, unresolved = reads(f"{command}\n", tmp_path)
    assert found == {} and [(line, why, said) for line, why, said in unresolved] == [
        (1, reason, text)
    ]


@pytest.mark.parametrize(
    "command",
    [
        "aws s3 ls",
        "aws secretsmanager list-secrets",
        "aws secretsmanager put-secret-value --secret-id x",
        "vault kv put -mount=secret app/x a=b",
        "vault status",
        "gcloud secrets list",
        "az keyvault secret list --vault-name kv-prod",
        "databricks secrets list-scopes",
        "aws",
        "vault",
    ],
)
def test_a_command_that_reads_no_value_is_no_reference(tmp_path, command):
    assert reads(f"{command}\n", tmp_path) == ({}, [])


def test_a_literal_in_an_argument_the_reader_did_not_read_stays_out_of_the_graph(tmp_path):
    """Another argument of a store command — an endpoint, a profile, a header, an environment assignment — is not read."""
    script = (
        "#!/bin/sh\n"
        'gcloud run deploy api --set-env-vars=LOG_LEVEL=PLANTEDENVVAR --set-secrets="DB_PASSWORD=$NAME:latest"\n'
        'aws secretsmanager get-secret-value --secret-id "$SECRET_ID" --endpoint-url https://PLANTEDUSER:PLANTEDPASS@aws.example.com\n'
        'vault kv get -field=pw "secret/$APP" -header "X-Vault-Token=PLANTEDHEADER"\n'
        'az keyvault secret show --id "https://kv.vault.azure.net/secrets/db?sig=PLANTEDQUERY"\n'
        "aws ssm get-parameter --name /prod/db/password --with-decryption --profile prod "
        "--endpoint-url https://PLANTEDUSER:PLANTEDPASS@ssm.example.com\n"
    )
    document = scan(write_tree(tmp_path / "t", {"fetch.sh": script}))
    assert "PLANTED" not in to_json(document)


def test_a_workflow_step_s_script_is_read_the_same_way(tmp_path):
    workflow = "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: |\n          echo start\n          aws secretsmanager get-secret-value --secret-id prod/deploy\n"
    document = scan(write_tree(tmp_path / "t", {".github/workflows/ci.yml": workflow}))
    (edge,) = [e for e in document["edges"] if e["dst"] == "aws-sm:prod/deploy"]
    assert edge["kind"] == "reads" and edge["evidence"][0] == {
        "file": ".github/workflows/ci.yml",
        "line": 8,
        "reader": "shell.store-read",
        "text": "aws secretsmanager get-secret-value --secret-id=prod/deploy",
    }


def test_a_secret_a_script_fetches_is_never_a_dead_candidate(gcloud, tmp_path):  # noqa: F811
    record = load(probed(tmp_path, ()))
    root = write_tree(tmp_path / "repo", {"a.txt": "nothing\n"})
    assert ("no-reference-read", "gcp-sm:example-project/forgotten") in [
        (g["kind"], g["node"]) for g in scan(root, probes=[record])["gaps"]
    ]
    root = write_tree(
        tmp_path / "repo2",
        {
            "fetch.sh": "gcloud secrets versions access latest --secret=forgotten --project=example-project\n"
        },
    )
    assert ("no-reference-read", "gcp-sm:example-project/forgotten") not in [
        (g["kind"], g["node"]) for g in scan(root, probes=[record])["gaps"]
    ]


def test_a_cloud_run_deploy_binds_each_variable_to_its_secret_and_mounts_the_rest(tmp_path):
    script = (
        "gcloud run deploy api --image gcr.io/p/api --project example-project \\\n"
        "  --set-secrets=DB_PASSWORD=db-pass:latest,API_KEY=projects/123456789012/secrets/api-key:3,/etc/tls/cert=tls-cert:1\n"
        "gcloud run jobs update batch --update-secrets REGIONAL=projects/p-123456/locations/us-east1/secrets/r:2\n"
        'gcloud run services update api --update-secrets "TOKEN=$SECRET:latest"\n'
        'gcloud run deploy x --set-secrets "BAD=:1,ALSO=has space:1"\n'
        'gcloud run deploy y --project "$P" --set-secrets K=s:1\n'
        "gcloud run services list\n"
    )
    document = scan(
        write_tree(
            tmp_path / "t",
            {
                "deploy.sh": script,
                "app.py": "import os\nos.environ['DB_PASSWORD']\nos.environ['API_KEY']\n",
            },
        )
    )
    named = sorted(
        (e["dst"], e["name"], e["attrs"].get("version"))
        for e in document["edges"]
        if e["kind"] == "mentions" and e["evidence"][0]["reader"] == "shell.store-read"
    )
    assert named == [
        ("gcp-sm:123456789012/api-key", "API_KEY", "3"),
        ("gcp-sm:example-project/db-pass", "DB_PASSWORD", "latest"),
        ("gcp-sm:example-project/tls-cert", "", "1"),
        ("gcp-sm:p-123456@us-east1/r", "REGIONAL", "2"),
    ]
    # Bound for this repository's code: the reads join their secrets.
    assert sorted((e["src"], e["dst"]) for e in document["edges"] if e["kind"] == "bound-to") == [
        ("env:.:API_KEY", "gcp-sm:123456789012/api-key"),
        ("env:.:DB_PASSWORD", "gcp-sm:example-project/db-pass"),
    ]
    assert sorted(
        (u["line"], u["reason"], u["text"])
        for u in document["unresolved"]
        if u["reader"] == "shell.store-read"
    ) == [
        (4, "the secrets are computed", "gcloud run services update api"),
        (5, "a secret is not written NAME=SECRET:VERSION", "ALSO=has space:1"),
        (5, "a secret is not written NAME=SECRET:VERSION", "BAD=:1"),
        (6, "the secrets are computed", "gcloud run deploy y"),
    ]


def test_the_deploy_cloudrun_action_binds_its_secrets_as_a_deploy_does(tmp_path):
    workflow = """on: push
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: google-github-actions/deploy-cloudrun@v2
        with:
          service: api
          project_id: example-project
          secrets: |-
            # As an environment variable:
            DB_PASSWORD=db-pass:latest

            # As a volume mount:
            /secrets/api/key=api-key:3,BAD=:1
      - uses: google-github-actions/deploy-cloudrun@v2
        with:
          secrets: ${{ vars.SECRETS }}
      - uses: google-github-actions/deploy-cloudrun@v2
        with:
          project_id: ${{ vars.PROJECT }}
          secrets: K=s:1
      - uses: google-github-actions/deploy-cloudrun@v2
        with:
          secrets: '{}'
      - uses: other/action@v1
        with:
          secrets: OTHER=o:1
"""
    document = scan(
        write_tree(
            tmp_path / "t",
            {
                ".github/workflows/deploy.yml": workflow,
                "app.py": "import os\nos.environ['DB_PASSWORD']\n",
            },
        )
    )
    named = sorted(
        (e["dst"], e["name"], e["attrs"].get("version"), e["evidence"][0]["line"])
        for e in document["edges"]
        if e["kind"] == "mentions" and e["dst"].startswith("gcp-sm:")
    )
    assert named == [
        ("gcp-sm:example-project/api-key", "", "3", 10),
        ("gcp-sm:example-project/db-pass", "DB_PASSWORD", "latest", 10),
    ]
    assert [(e["src"], e["dst"]) for e in document["edges"] if e["kind"] == "bound-to"] == [
        ("env:.:DB_PASSWORD", "gcp-sm:example-project/db-pass")
    ]
    assert sorted(
        (u["line"], u["reason"], u["text"])
        for u in document["unresolved"]
        if u["reason"]
        in ("a secret is not written NAME=SECRET:VERSION", "the secrets are computed")
    ) == [
        (10, "a secret is not written NAME=SECRET:VERSION", "BAD=:1"),
        (18, "the secrets are computed", "deploy-cloudrun with secrets: ..."),
        (22, "the secrets are computed", "deploy-cloudrun with secrets: ..."),
    ]
