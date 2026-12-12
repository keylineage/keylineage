"""Item 35: A file keylineage cannot read never leaves a store entry or binding dead."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from conftest import write_tree

from keylineage.audit import audit, findings
from keylineage.clean import UNREAD_FILES, PlanError, plan
from keylineage.cli import main
from keylineage.model import MARKER_KEY
from keylineage.readers import cpp, shell
from keylineage.scan import scan
from keylineage.unbind import patch
from keylineage.walk import MAX_FILE_BYTES

HELM_DEPLOYMENT = """{{- if .Values.enabled }}
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ include "app.fullname" . }}
spec:
  template:
    spec:
      containers:
        - name: api
          envFrom:
            - secretRef:
                name: {{ .Values.secretName }}
{{- end }}
"""

HELM_EXTERNAL_SECRET = """{{- if .Values.enabled }}
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: {{ include "app.fullname" . }}
spec:
  target:
    name: {{ .Values.secretName }}
  data:
    - secretKey: OPENAI_API_KEY
      remoteRef:
        key: prod/openai
{{- end }}
"""

RENDERED_CHART = """apiVersion: v1
kind: Pod
metadata:
  name: api
spec:
  containers:
    - name: api
      env:
        - name: OPENAI_API_KEY
          valueFrom:
            secretKeyRef:
              name: api-secrets
              key: OPENAI_API_KEY
---
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: api-secrets
spec:
  secretStoreRef:
    name: aws
    kind: ClusterSecretStore
  target:
    name: api-secrets
  data:
    - secretKey: OPENAI_API_KEY
      remoteRef:
        key: prod/openai
---
apiVersion: external-secrets.io/v1beta1
kind: ClusterSecretStore
metadata:
  name: aws
spec:
  provider:
    aws:
      service: SecretsManager
      region: us-east-1
"""


def _aws_probe(secret_name: str, accessed: str = "2026-11-28T00:00:00Z") -> dict:
    return {
        MARKER_KEY: "probe",
        "schema": 1,
        "kind": "aws-secrets",
        "account": "123456789012",
        "profile": "prod",
        "as": "arn:aws:iam::123456789012:user/op",
        "started_at": "2026-11-29T00:00:00Z",
        "finished_at": "2026-11-29T00:00:01Z",
        "complete": True,
        "file": "aws.json",
        "regions": [
            {
                "region": "us-east-1",
                "secrets": {
                    "outcome": "listed",
                    "entries": [
                        {
                            "name": secret_name,
                            "arn": f"arn:aws:secretsmanager:us-east-1:123456789012:secret:{secret_name}-AbCdEf",
                            "accessed": accessed,
                            "changed": "2026-11-01T00:00:00Z",
                            "deleted": "",
                        }
                    ],
                },
                "parameters": {"outcome": "listed", "entries": []},
            }
        ],
        "problems": [],
    }


def _gh_probe(repo_slug: str, secrets: list[str]) -> dict:
    return {
        MARKER_KEY: "probe",
        "schema": 1,
        "kind": "github-actions-secrets",
        "host": "github.com",
        "as": "octo",
        "started_at": "2026-11-29T00:00:00Z",
        "finished_at": "2026-11-29T00:00:01Z",
        "complete": True,
        "file": "gh.json",
        "repositories": [
            {
                "repository": repo_slug,
                "outcome": "listed",
                "secrets": [{"name": n, "updated_at": "2026-11-01T00:00:00Z"} for n in secrets],
                "environments": {"outcome": "listed", "names": []},
                "environment_secrets": [],
            }
        ],
        "organisations": [],
        "problems": [],
    }


def test_unparsed_helm_chart_never_leaves_aws_secret_dead_and_blocks_clean_plan_until_overridden(
    tmp_path: Path, capsys
):
    root = write_tree(
        tmp_path,
        {
            "chart/Chart.yaml": "apiVersion: v2\nname: api\nversion: 0.1.0\n",
            "chart/templates/deployment.yaml": HELM_DEPLOYMENT,
            "chart/templates/external-secret.yaml": HELM_EXTERNAL_SECRET,
            "app.py": 'import os\ndef call():\n    return os.environ["OPENAI_API_KEY"]\n',
        },
    )
    document = scan(root, probes=[_aws_probe("prod/openai")])

    # Not called dead — downgraded to file-not-read under Not known
    assert [g for g in document["gaps"] if g["kind"] == "no-reference-read"] == []
    fnr = [
        g
        for g in document["gaps"]
        if g["kind"] == "file-not-read" and g["node"] == "aws-sm:prod/openai"
    ]
    assert len(fnr) == 1
    assert fnr[0]["was"] == "no-reference-read"
    assert fnr[0]["files"] == [
        "chart/templates/deployment.yaml",
        "chart/templates/external-secret.yaml",
    ]
    assert fnr[0]["retrieved"] == "2026-11-28T00:00:00Z"

    text = audit(document)
    assert "0 dead candidates" in text
    assert (
        "not read: 2 files could not be read in full (chart/templates/deployment.yaml, chart/templates/external-secret.yaml)"
        in text
    )
    assert "Stored or bound, and a file that may reference it was not read" in text
    assert "unread: chart/templates/deployment.yaml, chart/templates/external-secret.yaml" in text
    assert "last retrieved 2026-11-28T00:00:00Z" in text

    # clean plan refuses without --accept-unread
    with pytest.raises(PlanError, match="could not be read in full"):
        plan(document, ["aws-sm:prod/openai"])

    # --accept-unread naming an entry not in --entry is refused
    with pytest.raises(PlanError, match="--accept-unread names"):
        plan(document, ["aws-sm:prod/openai"], accept_unread=["aws-sm:other"])

    # --accept-unread still enforces --unread-since
    with pytest.raises(PlanError, match="something still reads it"):
        plan(
            document,
            ["aws-sm:prod/openai"],
            unread_since="2026-11-20",
            accept_unread=["aws-sm:prod/openai"],
        )

    # With --accept-unread, plan succeeds, records accept_unread in inputs (hashed), and notes UNREAD_FILES on delete step
    built, _ = plan(document, ["aws-sm:prod/openai"], accept_unread=["aws-sm:prod/openai"])
    assert ("accept_unread", "aws-sm:prod/openai") in built.inputs
    assert UNREAD_FILES in built.steps[-1].says

    # CLI end-to-end with saved graph + --accept-unread
    graph_file = tmp_path / "graph.json"
    graph_file.write_text(json.dumps(document), encoding="utf-8")
    assert (
        main(
            [
                "clean",
                "plan",
                str(graph_file),
                "--entry",
                "aws-sm:prod/openai",
                "--accept-unread",
                "aws-sm:prod/openai",
            ]
        )
        == 0
    )
    assert "accept_unread = aws-sm:prod/openai" in capsys.readouterr().out

    # Rendered copy (no template-not-parsed): secret is in use and reaches code
    rendered_root = write_tree(
        tmp_path / "rendered",
        {
            "rendered.yaml": RENDERED_CHART,
            "app.py": 'import os\ndef call():\n    return os.environ["OPENAI_API_KEY"]\n',
        },
    )
    rendered_doc = scan(rendered_root, probes=[_aws_probe("prod/openai")])
    rendered_text = audit(rendered_doc)
    assert (
        "1 store entry in use, 0 dead candidates, 0 broken references, 0 not known" in rendered_text
    )
    assert "aws-sm:prod/openai" in rendered_text.split("In use")[1]


def test_store_scoped_isolation_helm_does_not_silence_github_actions_and_repo_workflow_error_is_repo_scoped(
    tmp_path: Path,
):
    # Repo A has an unparsed Helm template AND an unused GitHub Actions secret -> AWS is downgraded, GitHub Actions stays dead
    root = write_tree(
        tmp_path,
        {
            "github.com/acme/a/.git/HEAD": "ref: refs/heads/main\n",
            "github.com/acme/a/chart/templates/deployment.yaml": HELM_DEPLOYMENT,
            "github.com/acme/a/.github/workflows/ci.yml": "name: ci\non: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n",
            "github.com/acme/b/.git/HEAD": "ref: refs/heads/main\n",
            "github.com/acme/b/.github/workflows/broken.yml": "name: bad\non: [\n",
        },
    )
    gh_probe = {
        MARKER_KEY: "probe",
        "schema": 1,
        "kind": "github-actions-secrets",
        "host": "github.com",
        "as": "octo",
        "started_at": "2026-11-29T00:00:00Z",
        "finished_at": "2026-11-29T00:00:01Z",
        "complete": True,
        "file": "gh.json",
        "repositories": [
            {
                "repository": "acme/a",
                "outcome": "listed",
                "secrets": [{"name": "UNUSED_A", "updated_at": "2026-11-01T00:00:00Z"}],
                "environments": {"outcome": "listed", "names": []},
                "environment_secrets": [],
            },
            {
                "repository": "acme/b",
                "outcome": "listed",
                "secrets": [{"name": "UNUSED_B", "updated_at": "2026-11-01T00:00:00Z"}],
                "environments": {"outcome": "listed", "names": []},
                "environment_secrets": [],
            },
        ],
        "organisations": [],
        "problems": [],
    }
    doc = scan(root, probes=[_aws_probe("prod/orphan"), gh_probe])
    by_node = {g["node"]: g for g in doc["gaps"]}
    # AWS downgraded by Helm template & broken workflow
    assert by_node["aws-sm:prod/orphan"]["kind"] == "file-not-read"
    # Repo A GitHub secret is NOT silenced by Repo A's Helm chart or Repo B's broken workflow
    assert by_node["gh-secret:github.com/acme/a:UNUSED_A"]["kind"] == "no-reference-read"
    # Repo B GitHub secret IS downgraded by Repo B's broken workflow
    assert by_node["gh-secret:github.com/acme/b:UNUSED_B"]["kind"] == "file-not-read"

    # Repository-filtered audit only shows unread files of that repository
    audit_a = findings(doc, repository="github.com/acme/a")
    assert any("deployment.yaml" in line for line in audit_a["rests_on"])
    assert not any("broken.yml" in line for line in audit_a["rests_on"])


def test_unread_code_blocks_bound_not_named_and_unbind_while_non_store_language_does_not_silence_aws(
    tmp_path: Path,
):
    cfg = "MY_KEY: '{{resolve:secretsmanager:prod/my}}'\n"
    # Go parse error -> downgrades bound-not-named (and prevents unbind patch), does NOT silence AWS no-reference-read
    go_root = write_tree(
        tmp_path / "go",
        {
            "config.yaml": cfg,
            "main.go": "package main\nfunc broken( {\n",
        },
    )
    go_doc = scan(go_root, probes=[_aws_probe("prod/orphan")])
    go_gaps = {(g["kind"], g["node"]) for g in go_doc["gaps"]}
    assert ("file-not-read", "aws-sm:prod/my") in go_gaps
    assert ("no-reference-read", "aws-sm:prod/orphan") in go_gaps
    diff, _ = patch(go_root, go_doc)
    assert diff == ""

    # Python syntax error -> downgrades BOTH bound-not-named AND AWS no-reference-read
    py_root = write_tree(
        tmp_path / "py",
        {
            "config.yaml": cfg,
            "app.py": "def broken(:\n",
        },
    )
    py_doc = scan(py_root, probes=[_aws_probe("prod/orphan")])
    py_gaps = {(g["kind"], g["node"]) for g in py_doc["gaps"]}
    assert ("file-not-read", "aws-sm:prod/my") in py_gaps
    assert ("file-not-read", "aws-sm:prod/orphan") in py_gaps


def _vault_probe(path: str) -> dict:
    return {
        "kind": "vault-kv",
        "file": "vault.json",
        "server": "dev",
        "complete": True,
        "mounts": [
            {
                "mount": "secret",
                "version": "2",
                "folders": [
                    {"path": "", "outcome": "listed"},
                    {"path": "app/", "outcome": "listed"},
                ],
                "secrets": [{"path": path, "credential": ""}],
            }
        ],
    }


STORE_READS = (
    "aws secretsmanager get-secret-value --secret-id prod/api\nvault kv get -mount=secret app/db\n"
)
STORE_ENTRIES = ("aws-sm:prod/api", "vault:[secret]app/db")


def _store_entry_gaps(doc: dict) -> dict[str, str]:
    return {g["node"]: g["kind"] for g in doc["gaps"] if g["node"] in STORE_ENTRIES}


@pytest.mark.parametrize(
    "note", ["too-large", "not-utf8", "symlink-not-followed", "unreadable", "shell-partly-parsed"]
)
def test_a_shell_script_not_read_in_full_leaves_the_store_entries_it_may_read_not_known(
    tmp_path: Path, note: str
):
    """The shell reader reads store entries, and `written.read` finds an address in any file, so a script not
    read, or one whose read was lost to a syntax error, leaves AWS and Vault entries "not known", not dead."""
    root = Path(write_tree(tmp_path / "tree", {"README.md": "x\n"}))
    script = root / "deploy.sh"
    if note == "too-large":
        script.write_text(STORE_READS + "#" * (MAX_FILE_BYTES + 16) + "\n")
    elif note == "not-utf8":
        script.write_bytes(b"# caf\xe9\n" + STORE_READS.encode())
    elif note == "symlink-not-followed":
        outside = tmp_path / "outside.sh"
        outside.write_text(STORE_READS)
        script.symlink_to(outside)
    elif note == "unreadable":
        script.write_text(STORE_READS)
        script.chmod(0)
    else:
        # The arithmetic left open swallows the function that holds both reads.
        script.write_text("echo $(( \nf() {\n" + STORE_READS + "}\n")
    probes = [_aws_probe("prod/api"), _vault_probe("app/db")]
    try:
        doc = scan(str(root), probes=probes)
    finally:
        if note == "unreadable":
            script.chmod(0o644)
    assert [(n["file"], n["kind"]) for n in doc["notes"]] == [("deploy.sh", note)]
    assert _store_entry_gaps(doc) == dict.fromkeys(STORE_ENTRIES, "file-not-read")
    assert "0 dead candidates" in audit(doc)

    # Read in full, the same script reads both entries, so neither is a gap.
    script.unlink()
    script.write_text(STORE_READS)
    assert _store_entry_gaps(scan(str(root), probes=probes)) == {}


def test_a_shell_script_never_parsed_leaves_the_store_entries_it_may_read_not_known(
    tmp_path: Path, monkeypatch
):
    monkeypatch.setattr(shell, "_on_own_stack", lambda size, work: False)
    doc = scan(
        write_tree(tmp_path, {"deploy.sh": STORE_READS}),
        probes=[_aws_probe("prod/api"), _vault_probe("app/db")],
    )
    assert [n["kind"] for n in doc["notes"]] == ["shell-not-parsed"]
    assert _store_entry_gaps(doc) == dict.fromkeys(STORE_ENTRIES, "file-not-read")


@pytest.mark.parametrize("rel", ["main.go", "src/main.rs", "Main.java"])
def test_a_go_rust_or_java_file_not_read_leaves_the_store_entries_it_may_name_not_known(
    tmp_path: Path, rel: str
):
    """`written.read` finds an ARN in a Go, Rust or Java file as in any other, so one that could not be read at
    all leaves the store entries "not known". A partly parsed one does not (it is pinned above): its text was read."""
    arn = "arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/api-AbCdEf"
    probes = [_aws_probe("prod/api"), _vault_probe("app/db")]
    root = Path(write_tree(tmp_path, {"README.md": "x\n"}))
    (root / rel).parent.mkdir(parents=True, exist_ok=True)
    (root / rel).write_bytes(b"// caf\xe9\n// " + arn.encode() + b"\n")
    doc = scan(str(root), probes=probes)
    assert [(n["file"], n["kind"]) for n in doc["notes"]] == [(rel, "not-utf8")]
    assert _store_entry_gaps(doc) == dict.fromkeys(STORE_ENTRIES, "file-not-read")

    (root / rel).write_text("// " + arn + "\n")
    assert _store_entry_gaps(scan(str(root), probes=probes)) == {
        "vault:[secret]app/db": "no-reference-read"
    }


def test_unparsed_k8s_template_downgrades_no_consumer_read_and_prevents_only_dead_cascade(
    tmp_path: Path,
):
    es = (
        "apiVersion: external-secrets.io/v1beta1\nkind: ExternalSecret\nmetadata:\n  name: s\n"
        "spec:\n  secretStoreRef:\n    name: aws\n    kind: ClusterSecretStore\n"
        "  target:\n    name: api-secrets\n  data:\n    - secretKey: K\n      remoteRef:\n        key: prod/k\n"
        "---\napiVersion: external-secrets.io/v1beta1\nkind: ClusterSecretStore\nmetadata:\n  name: aws\n"
        "spec:\n  provider:\n    aws:\n      service: SecretsManager\n      region: us-east-1\n"
    )
    root = write_tree(
        tmp_path,
        {
            "chart/Chart.yaml": "apiVersion: v2\nname: api\nversion: 0.1.0\n",
            "chart/templates/es.yaml": es,
            "chart/templates/deployment.yaml": HELM_DEPLOYMENT,
        },
    )
    doc = scan(root, probes=[_aws_probe("prod/k")])
    # Secret key's no-consumer-read is downgraded to file-not-read, so aws-sm:prod/k is NOT called only-dead
    assert [g for g in doc["gaps"] if g["kind"] == "no-consumer-read"] == []
    assert any(g["kind"] == "file-not-read" and g["was"] == "no-consumer-read" for g in doc["gaps"])
    assert "0 dead candidates" in audit(doc)


@pytest.mark.parametrize(
    "reference",
    [
        'name: api-secrets\n                  key: "{{ .Values.key }}"',
        'name: "{{ .Values.secret }}"\n                  key: K',
    ],
)
def test_templated_secret_key_ref_leaves_the_key_and_its_store_entry_not_known(
    tmp_path: Path, reference: str
):
    manifest = (
        "apiVersion: external-secrets.io/v1beta1\nkind: ExternalSecret\nmetadata:\n  name: s\n"
        "spec:\n  secretStoreRef:\n    name: aws\n    kind: ClusterSecretStore\n"
        "  target:\n    name: api-secrets\n  data:\n    - secretKey: K\n      remoteRef:\n        key: prod/k\n"
        "---\napiVersion: external-secrets.io/v1beta1\nkind: ClusterSecretStore\nmetadata:\n  name: aws\n"
        "spec:\n  provider:\n    aws:\n      service: SecretsManager\n      region: us-east-1\n"
        "---\napiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: app\nspec:\n  template:\n"
        "    spec:\n      containers:\n        - name: c\n          env:\n            - name: E\n"
        "              valueFrom:\n                secretKeyRef:\n"
        f"                  {reference}\n"
    )
    doc = scan(write_tree(tmp_path, {"all.yaml": manifest}), probes=[_aws_probe("prod/k")])

    assert [g for g in doc["gaps"] if g["kind"] == "no-consumer-read"] == []
    assert any(
        g["kind"] == "file-not-read"
        and g["was"] == "no-consumer-read"
        and g["files"] == ["all.yaml"]
        for g in doc["gaps"]
    )
    assert "0 dead candidates" in audit(doc)


def test_terraform_buildkite_run_not_read_and_walk_note_scopes(tmp_path: Path):
    # 1. Broken Terraform in a separate infra repo downgrades BOTH cloud stores AND api's GitHub Actions secrets
    tf_root = write_tree(
        tmp_path / "tf",
        {
            "github.com/acme/api/.git/HEAD": "ref: refs/heads/main\n",
            "github.com/acme/api/app.py": "x = 1\n",
            "github.com/acme/infra/.git/HEAD": "ref: refs/heads/main\n",
            "github.com/acme/infra/main.tf": 'resource "aws_secretsmanager_secret" "s" {\n  name = \n',
        },
    )
    tf_doc = scan(tf_root, probes=[_aws_probe("prod/tf"), _gh_probe("acme/api", ["GH_TF"])])
    tf_by_node = {g["node"]: g["kind"] for g in tf_doc["gaps"]}
    assert tf_by_node["aws-sm:prod/tf"] == "file-not-read"
    assert tf_by_node["gh-secret:github.com/acme/api:GH_TF"] == "file-not-read"

    # 2. Broken Buildkite pipeline downgrades AWS, not GitHub Actions
    bk_root = write_tree(
        tmp_path / "bk",
        {
            "github.com/acme/api/.git/HEAD": "ref: refs/heads/main\n",
            "github.com/acme/api/.buildkite/pipeline.yml": "steps: [\n",
        },
    )
    bk_doc = scan(bk_root, probes=[_aws_probe("prod/bk"), _gh_probe("acme/api", ["GH_BK"])])
    bk_by_node = {g["node"]: g["kind"] for g in bk_doc["gaps"]}
    assert bk_by_node["aws-sm:prod/bk"] == "file-not-read"
    assert bk_by_node["gh-secret:github.com/acme/api:GH_BK"] == "no-reference-read"

    # 3. Workflow run-not-read (pwsh) downgrades repo GitHub Actions secret & bound-not-named, not AWS
    pwsh_root = write_tree(
        tmp_path / "pwsh",
        {
            "github.com/acme/api/.git/HEAD": "ref: refs/heads/main\n",
            "github.com/acme/api/.github/workflows/win.yml": (
                "name: win\non: push\njobs:\n  b:\n    runs-on: windows-latest\n    steps:\n      - run: echo hi\n"
            ),
        },
    )
    pwsh_doc = scan(pwsh_root, probes=[_aws_probe("prod/win"), _gh_probe("acme/api", ["GH_WIN"])])
    pwsh_by_node = {g["node"]: g["kind"] for g in pwsh_doc["gaps"]}
    assert pwsh_by_node["gh-secret:github.com/acme/api:GH_WIN"] == "file-not-read"
    assert pwsh_by_node["aws-sm:prod/win"] == "no-reference-read"

    # 4. Walk notes (`not-utf8`) by extension: workflow, python, go, tf, yaml, and unknown extension (+ >3 files truncation)
    walk_root = write_tree(
        tmp_path / "walk", {"github.com/acme/api/.git/HEAD": "ref: refs/heads/main\n"}
    )
    repo_dir = Path(walk_root) / "github.com/acme/api"
    (repo_dir / ".github/workflows").mkdir(parents=True)
    for rel in (
        ".github/workflows/bin.yml",
        "bin.py",
        "bin.go",
        "bin.tf",
        "bin.yaml",
        "bin.json",
    ):
        (repo_dir / rel).write_bytes(b"\xff\xfe\x00\n")
    walk_doc = scan(walk_root, probes=[_aws_probe("prod/walk"), _gh_probe("acme/api", ["GH_WALK"])])
    walk_text = audit(walk_doc)
    assert "not read: 6 files could not be read in full" in walk_text
    assert "(+1 more)" in walk_text
    assert "0 dead candidates" in walk_text


def test_c_and_cpp_notes_are_scoped_like_the_languages_they_read_as(tmp_path: Path, monkeypatch):
    """A C++ file that lost an environment read silences only code; one never parsed, or never opened, also the clouds
    its SDKs read, and never a GitHub Actions secret."""

    cfg = "MY_KEY: '{{resolve:secretsmanager:prod/my}}'\n"
    lost_read = 'static const char *const template = "X";\nconst char *k() { return getenv(template); }\n'  # `template`: C++'s keyword
    files = {
        "github.com/acme/a/.git/HEAD": "ref: refs/heads/main\n",
        "github.com/acme/a/config.yaml": cfg,
        "github.com/acme/a/main.cpp": lost_read,
    }
    probes = [_aws_probe("prod/orphan"), _gh_probe("acme/a", ["UNUSED_A"])]

    partly = scan(write_tree(tmp_path / "partly", files), probes=probes)
    assert [n["kind"] for n in partly["notes"]] == ["cpp-partly-parsed"]
    gaps = {(g["kind"], g["node"]) for g in partly["gaps"]}
    assert ("file-not-read", "aws-sm:prod/my") in gaps
    assert ("no-reference-read", "aws-sm:prod/orphan") in gaps
    assert ("no-reference-read", "gh-secret:github.com/acme/a:UNUSED_A") in gaps

    monkeypatch.setattr(cpp, "_on_own_stack", lambda size, work: False)
    never = scan(write_tree(tmp_path / "never", files), probes=probes)
    assert [n["kind"] for n in never["notes"]] == ["cpp-not-parsed"]
    gaps = {(g["kind"], g["node"]) for g in never["gaps"]}
    assert ("file-not-read", "aws-sm:prod/orphan") in gaps
    assert ("no-reference-read", "gh-secret:github.com/acme/a:UNUSED_A") in gaps
    monkeypatch.undo()

    root = write_tree(tmp_path / "locked", files)
    locked = Path(root) / "github.com/acme/a/main.cpp"
    locked.chmod(0)
    try:
        unopened = scan(root, probes=probes)
    finally:
        locked.chmod(0o644)
    assert [(n["file"], n["kind"]) for n in unopened["notes"] if n["kind"] == "unreadable"] == [
        ("github.com/acme/a/main.cpp", "unreadable")
    ]
    gaps = {(g["kind"], g["node"]) for g in unopened["gaps"]}
    assert ("file-not-read", "aws-sm:prod/orphan") in gaps
    assert ("no-reference-read", "gh-secret:github.com/acme/a:UNUSED_A") in gaps


def test_agent_skill_symlinks_do_not_downgrade_unused_secrets_and_skill_md_matches_ingested_envs(
    tmp_path: Path,
):
    """A symlinked agent skill under `.github/skills/` must not emit `symlink-not-followed` or silence dead candidates,
    and regular `SKILL.md` files match already-ingested env vars without inventing new ones."""
    root = write_tree(
        tmp_path,
        {
            "repo-a/.git/HEAD": "ref: refs/heads/main\n",
            "repo-a/.claude/skills/trigger-sns-context-build/SKILL.md": (
                "# Trigger SNS context build\n"
                "Uses $SNS_BUILD_TOKEN and $EXTRA_SECRET_TOKEN and mentions UNRELATED_DOC_WORD.\n"
            ),
            "repo-a/job.json": '{\n  "SNS_BUILD_TOKEN": "{{secrets/ml/sns}}"\n}\n',
            "repo-a/app.py": 'import os\nx = os.environ["EXTRA_SECRET_TOKEN"]\n',
            "repo-b/.git/HEAD": "ref: refs/heads/main\n",
            "repo-b/.claude/skills/empty/SKILL.md": "# No envs in this repo\n",
            "repo-b/app.py": "x = 1\n",
        },
    )
    gh_skills = Path(root) / "repo-a" / ".github" / "skills"
    gh_skills.mkdir(parents=True)
    (gh_skills / "trigger-sns-context-build").symlink_to(
        Path(root) / "repo-a" / ".claude" / "skills" / "trigger-sns-context-build"
    )
    bad_skill = Path(root) / "repo-a" / ".claude" / "skills" / "bad"
    bad_skill.mkdir(parents=True)
    (bad_skill / "SKILL.md").write_bytes(b"\xff\xfe\x00\n")

    doc = scan(root, probes=[_aws_probe("prod/unused")])
    assert doc["notes"] == []
    by_node = {g["node"]: g["kind"] for g in doc["gaps"]}
    assert by_node["aws-sm:prod/unused"] == "no-reference-read"
    edges = {(e["src"], e["kind"], e["dst"]) for e in doc["edges"]}
    assert (
        "file:repo-a/.claude/skills/trigger-sns-context-build/SKILL.md",
        "reads",
        "env:repo-a:SNS_BUILD_TOKEN",
    ) in edges
    assert (
        "file:repo-a/.claude/skills/trigger-sns-context-build/SKILL.md",
        "reads",
        "env:repo-a:EXTRA_SECRET_TOKEN",
    ) in edges
    assert not any(n["id"] == "env:repo-a:UNRELATED_DOC_WORD" for n in doc["nodes"])


def test_skill_markdown_evidence_is_the_env_name_not_the_line(tmp_path: Path) -> None:
    """A skill's Markdown line that quotes values next to an env name puts neither value in the graph or the page.

    The evidence is by the reader `skill.markdown` and says the name alone: the line it was on is
    prose, free to hold `export STRIPE_KEY=<a key>` or a password, and the line once went in whole.
    """
    key = "sk_live_" + "Q7rPlanted" * 3
    password = "hunter2-planted-Zx9"
    root = write_tree(
        tmp_path,
        {
            "src/app.py": 'import os\nkey = os.environ["STRIPE_KEY"]\n',
            ".github/skills/deploy/SKILL.md": (
                f"# Deploy\nRun with: export STRIPE_KEY={key} password={password} then go\n"
            ),
        },
    )
    doc = scan(root)
    skill = [e for e in doc["edges"] if e["src"] == "file:.github/skills/deploy/SKILL.md"]
    assert [(e["kind"], e["dst"]) for e in skill] == [("reads", "env:.:STRIPE_KEY")]
    assert skill[0]["evidence"] == [
        {
            "file": ".github/skills/deploy/SKILL.md",
            "line": 2,
            "reader": "skill.markdown",
            "text": "STRIPE_KEY",
        }
    ]
    written = json.dumps(doc)
    assert key not in written and password not in written
    page = tmp_path / "page.html"
    assert main(["ui", root, "--out", str(page)]) == 0
    shown = page.read_text(encoding="utf-8")
    assert "STRIPE_KEY" in shown
    assert key not in shown and password not in shown
