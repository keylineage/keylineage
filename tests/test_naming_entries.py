"""`naming plan --entries`: what refers to a credential's old Vault fields and Databricks keys moves to their standardized twins."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest
from conftest import write_tree
from test_databricks import Tool, probed

from keylineage.cli import _copies, main
from keylineage.naming import entries
from keylineage.naming.apply import _verify_entries, apply_plan
from keylineage.naming.plan import (
    NamingPlanError,
    build_entries_plan,
    build_plan,
    load_plan,
    plan_from_document,
    plan_to_json,
    render_plan,
)
from keylineage.naming.policy import load_policy_bytes
from keylineage.naming.spans import ManualHit
from keylineage.scan import scan

POLICY_TOML = '[naming]\n[naming.schemas.pinecone]\nsegments = ["provider", "project", "role"]\n'
POLICY = load_policy_bytes(POLICY_TOML.encode())
TWIN = "PINECONE__DEFAULT__PROJECT_EDITOR"
LABEL = "pinecone-prod"
VAULT_OLD, VAULT_TWIN = "vault:[secret]ml/pinecone#api_key", f"vault:[secret]ml/pinecone#{TWIN}"
SCOPE_OLD, SCOPE_TWIN = "databricks:ml-scope/pinecone-api-key", f"databricks:ml-scope/{TWIN}"
STATEMENT = f'[copies]\n{LABEL} = ["{VAULT_OLD}", "{SCOPE_OLD}", "{VAULT_TWIN}", "{SCOPE_TWIN}"]\n'

JOB_PY = """import hvac

client = hvac.Client()
key = dbutils.secrets.get(scope="ml-scope", key="pinecone-api-key")
other = dbutils.secrets.get('ml-scope', 'pinecone-api-key')
resp = client.secrets.kv.v2.read_secret_version(path="ml/pinecone", mount_point="secret")
value = resp["data"]["data"]["api_key"]
host = resp["data"]["data"]["host"]
direct = client.secrets.kv.v2.read_secret_version(path="ml/pinecone", mount_point="secret")["data"]["data"]["api_key"]
"""
ESO = """apiVersion: external-secrets.io/v1beta1
kind: SecretStore
metadata:
  name: vault
spec:
  provider:
    vault:
      server: https://vault.example.com
      path: secret
      version: v2
---
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: pinecone
spec:
  secretStoreRef:
    name: vault
    kind: SecretStore
  target:
    name: pinecone
  data:
    - secretKey: PINECONE_API_KEY
      remoteRef:
        key: ml/pinecone
        property: api_key
"""
AVP = """apiVersion: v1
kind: Secret
metadata:
  name: pinecone
stringData:
  PINECONE_API_KEY: <path:secret/data/ml/pinecone#api_key>
"""
TREE = {
    "job.py": JOB_PY,
    "run.sh": "databricks secrets get-secret ml-scope pinecone-api-key\n",
    "cluster.json": '{"spark_env_vars": {"PINECONE_API_KEY": "{{secrets/ml-scope/pinecone-api-key}}"}}\n',
    "eso.yaml": ESO,
    "avp.yaml": AVP,
    "agent.ctmpl": '{{ with secret "secret/data/ml/pinecone" }}\nPINECONE_API_KEY={{ .Data.data.api_key }}\n{{ end }}\n',
}
LISTED = [{"key": "pinecone-api-key"}, {"key": TWIN}]


@pytest.fixture
def made(tmp_path):
    return make_tree(tmp_path)


def make_tree(tmp_path):
    """The sample tree, its statement of copies, and a probe of the workspace that lists both keys."""
    root = write_tree(tmp_path / "work", TREE)
    (tmp_path / "work" / ".git").mkdir()
    statement = tmp_path / "copies.toml"
    statement.write_text(STATEMENT)
    probe = probed(Tool(secrets={"ml-scope": LISTED}), pause_seconds=0)
    (tmp_path / "dbx.json").write_text(json.dumps(probe))
    return root, statement, probe


def copies_of(statement) -> dict:
    return _copies(str(statement))


def plan_of(root, statement, probe, **more):
    return build_entries_plan(
        root,
        POLICY,
        POLICY_TOML,
        LABEL,
        probes=[probe],
        avp_backend="vault",
        copies=copies_of(statement),
        **more,
    )


# --- The whole way: plan, apply, verify, plan again ---------------------------------------------------


def test_every_reference_to_an_old_entry_moves_to_its_twin_and_nothing_else_changes(made):
    root, statement, probe = made
    plan = plan_of(root, statement, probe)

    assert [(e.old, e.new, e.references) for e in plan.entries] == [
        (SCOPE_OLD, SCOPE_TWIN, 4),
        (VAULT_OLD, VAULT_TWIN, 5),
    ]
    assert plan.skipped == () and plan.entries_review == () and plan.renames == ()
    edits = sorted(
        (pf.rel, s.line, s.old_text, s.new_text, s.role, s.kind)
        for pf in plan.files
        for s in pf.spans
    )
    assert [(rel, line, old) for rel, line, old, *_ in edits] == [
        ("agent.ctmpl", 2, "api_key"),
        ("avp.yaml", 6, "api_key"),
        ("cluster.json", 1, "pinecone-api-key"),
        ("eso.yaml", 26, "api_key"),
        ("job.py", 4, "pinecone-api-key"),
        ("job.py", 5, "pinecone-api-key"),
        ("job.py", 7, "api_key"),
        ("job.py", 9, "api_key"),
        ("run.sh", 1, "pinecone-api-key"),
    ]
    assert {new for *_, new, _, _ in edits} == {TWIN}
    assert {kind for *_, kind in edits} == {"entry"}
    assert {(rel, role) for rel, *_, role, _ in edits} >= {
        ("job.py", "code"),
        ("run.sh", "code"),
        ("eso.yaml", "config"),
    }

    result = apply_plan(
        plan, approve=plan.digest(), root=root, probes=[probe], copies=copies_of(statement)
    )
    assert result.verified and sorted(result.files_written) == [
        "agent.ctmpl",
        "avp.yaml",
        "cluster.json",
        "eso.yaml",
        "job.py",
        "run.sh",
    ]
    text = (Path(root) / "job.py").read_text()
    assert text == JOB_PY.replace('"pinecone-api-key"', f'"{TWIN}"').replace(
        "'pinecone-api-key'", f"'{TWIN}'"
    ).replace('["api_key"]', f'["{TWIN}"]')
    assert '["host"]' in text  # another field of the secret is left alone
    assert f"property: {TWIN}\n" in (Path(root) / "eso.yaml").read_text()
    assert f"{{{{ .Data.data.{TWIN} }}}}" in (Path(root) / "agent.ctmpl").read_text()

    # Planned again, nothing refers to an old entry: nothing is left to do.
    again = plan_of(root, statement, probe)
    assert render_plan(root, again).splitlines()[0].endswith(": 0 entries, 0 file(s)")
    assert "References moved" not in render_plan(root, again)
    assert again.files == () and {s["detail"] for s in again.skipped} == {
        "nothing in the files refers to it"
    }


def test_the_plan_is_kept_sealed_and_says_each_edit_since_the_diff_hides_values(made, tmp_path):
    root, statement, probe = made
    plan = plan_of(root, statement, probe)
    document = json.loads(plan_to_json(plan))
    assert document["schema"] == "2.2" and document["credential"] == LABEL
    assert document["mode"] == "atomic" and document["scope"] == "all"
    path = tmp_path / "plan.json"
    path.write_text(plan_to_json(plan))
    assert load_plan(str(path)) == plan

    shown = render_plan(root, plan, "plan.json")
    assert shown.startswith(f"keylineage naming plan (entries of {LABEL}): 2 entries, 6 file(s)\n")
    assert f"  {SCOPE_OLD} -> {SCOPE_TWIN}  (4 reference(s))\n" in shown
    assert "A Vault twin is taken as stated" in shown
    assert f"  avp.yaml:6  api_key -> {TWIN}\n" in shown
    assert f"  cluster.json:1  pinecone-api-key -> {TWIN}\n" in shown
    assert (
        f"To apply: keylineage naming apply plan.json --approve {plan.digest()} --root={root}\n"
        in shown
    )
    one = replace(plan, entries=plan.entries[:1], files=())
    assert "(entries of pinecone-prod): 1 entry, 0 file(s)" in render_plan(root, one)
    assert "Vault twin" not in render_plan(root, one) and "To apply" not in render_plan(root, one)


def test_a_plan_of_names_keeps_its_schema_and_its_hash(tmp_path):
    root = write_tree(tmp_path / "r", {"app.py": "import os\nos.environ['PINECONE_API_KEY']\n"})
    plan = build_plan(root, POLICY, POLICY_TOML)
    document = json.loads(plan_to_json(plan))
    assert document["schema"] == "2.1"
    assert not {"credential", "entries", "entries_review"} & set(document)
    # A plan of names that says it has entries is refused, as is any field it does not have.
    with pytest.raises(NamingPlanError, match="unknown field 'credential'"):
        plan_from_document(document | {"credential": LABEL})


def test_a_plan_of_entries_that_is_not_whole_is_refused(made):
    root, statement, probe = made
    document = json.loads(plan_to_json(plan_of(root, statement, probe)))
    for broken in (
        {"credential": ""},
        {"credential": 3},
        {"entries": "x"},
        {"entries_review": [{"file": "a"}]},
        {"entries": [{"credential": LABEL, "old": "a", "new": "b", "references": 0}]},
        {"entries": [{"credential": "other", "old": "a", "new": "b", "references": 1}]},
        {"entries": [{"credential": LABEL, "old": "a", "new": "b", "references": 1, "x": 1}]},
        {"entries": [{"credential": LABEL, "old": 1, "new": "b", "references": 1}]},
        {"entries": [{"credential": LABEL, "old": "a", "new": None, "references": 1}]},
        {"entries": [{"credential": LABEL, "old": "a", "new": "b", "references": True}]},
    ):
        with pytest.raises(NamingPlanError, match="entries are malformed"):
            plan_from_document(document | broken)
    for broken in ({"mode": "introduce"}, {"scope": "code"}, {"renames": [{}]}):
        with pytest.raises(NamingPlanError, match="atomic, of every scope, and renames no name"):
            plan_from_document(document | broken)
    with pytest.raises(NamingPlanError, match="hash does not match"):
        plan_from_document(
            document | {"entries_review": [{"file": "a", "line": 1, "excerpt": "x"}]}
        )


def test_the_command_plans_entries_and_refuses_what_does_not_apply(made, tmp_path, capfd):
    root, statement, _ = made
    policy = tmp_path / "naming.toml"
    policy.write_text(POLICY_TOML)
    base = [
        "naming",
        "plan",
        root,
        "--policy",
        str(policy),
        "--copies",
        str(statement),
        "--probe",
        str(tmp_path / "dbx.json"),
        "--avp-backend",
        "vault",
    ]
    assert main([*base, "--entries", "--credential", LABEL, "--out", str(tmp_path / "p.json")]) == 0
    assert "(entries of pinecone-prod): 2 entries, 6 file(s)" in capfd.readouterr().out
    assert load_plan(str(tmp_path / "p.json")).credential == LABEL
    for wrong, said in (
        (["--entries"], "--entries needs --credential LABEL"),
        (["--credential", LABEL], "--entries needs --credential LABEL"),
        (["--entries", "--credential", LABEL, "--name", "X"], "do not apply"),
        (["--entries", "--credential", LABEL, "--mode", "atomic"], "do not apply"),
        (["--entries", "--credential", LABEL, "--scope", "code"], "do not apply"),
        (["--entries", "--credential", LABEL, "--rewrite-default-reads"], "do not apply"),
        (["--entries", "--credential", LABEL, "--rename-globals"], "do not apply"),
    ):
        assert main([*base, *wrong]) != 0
        assert said in capfd.readouterr().err
    with pytest.raises(NamingPlanError, match=r"needs the statement of copies"):
        build_entries_plan(root, POLICY, POLICY_TOML, LABEL)
    with pytest.raises(NamingPlanError, match="no entry is a copy of nobody"):
        build_entries_plan(root, POLICY, POLICY_TOML, "nobody", copies=copies_of(statement))


# --- Twins --------------------------------------------------------------------------------------------


def document_of(*copies: str, listed=(), extra_nodes=()) -> dict:
    nodes = [{"id": c, "kind": c.split(":")[0], "attrs": {}} for c in copies]
    nodes += [
        {
            "id": f"databricks:[{host}]{scope}/{key}",
            "kind": "databricks",
            "attrs": {"workspace": host, "scope": scope, "key": key},
        }
        for host, scope, key in listed
    ]
    edges = [
        {"kind": "copy-of", "src": c, "dst": f"credential:{LABEL}", "evidence": []} for c in copies
    ]
    return {"nodes": nodes + list(extra_nodes), "edges": edges}


def test_an_old_entry_s_twin_is_the_one_standardized_entry_of_its_secret_or_scope():
    host = "ws.cloud.databricks.com"
    pairs, skipped = entries.twins(
        document_of(
            VAULT_OLD,
            VAULT_TWIN,
            SCOPE_OLD,
            SCOPE_TWIN,
            "vault:[secret]ml/pinecone",
            "aws-sm:x",
            listed=[(host, "ml-scope", TWIN)],
        ),
        LABEL,
        POLICY,
    )
    assert [(o.spec, t.spec) for o, t in pairs] == [
        (SCOPE_OLD, SCOPE_TWIN),
        (VAULT_OLD, VAULT_TWIN),
    ]
    assert skipped == []
    # One in another secret is no twin; two standardized in one scope are one too many.
    other = "vault:[secret]ml/other#api_key"
    two = f"databricks:ml-scope/{TWIN}_X"
    pairs, skipped = entries.twins(
        document_of(
            other,
            VAULT_TWIN,
            SCOPE_OLD,
            SCOPE_TWIN,
            "databricks:ml-scope/PINECONE__DEFAULT__PROJECT_VIEWER",
        ),
        LABEL,
        POLICY,
    )
    del two
    assert pairs == []
    assert [(s["name"], s["status"]) for s in skipped] == [
        (SCOPE_OLD, "blocked"),
        (other, "skipped"),
    ]
    assert "several entries of the same scope have standardized names" in skipped[0]["detail"]
    assert (
        skipped[1]["detail"]
        == f"no entry of the same secret with a standardized name is stated as a copy of {LABEL}"
    )


def test_a_databricks_twin_must_be_one_a_probe_listed_in_its_workspace():
    host = "ws.cloud.databricks.com"
    stated_with_host = f"databricks:[{host}]ml-scope/pinecone-api-key"
    twin_with_host = f"databricks:[{host}]ml-scope/{TWIN}"
    for document, planned in (
        (document_of(SCOPE_OLD, SCOPE_TWIN), False),
        (
            document_of(SCOPE_OLD, SCOPE_TWIN, listed=[(host, "ml-scope", "pinecone-api-key")]),
            False,
        ),
        (document_of(SCOPE_OLD, SCOPE_TWIN, listed=[(host, "other", TWIN)]), False),
        (
            document_of(stated_with_host, twin_with_host, listed=[("elsewhere", "ml-scope", TWIN)]),
            False,
        ),
        (document_of(stated_with_host, twin_with_host, listed=[(host, "ml-scope", TWIN)]), True),
        (document_of(SCOPE_OLD, SCOPE_TWIN, listed=[("anywhere", "ml-scope", TWIN)]), True),
    ):
        pairs, skipped = entries.twins(document, LABEL, POLICY)
        assert bool(pairs) is planned
        if not planned:
            assert "no probe listed its twin" in skipped[0]["detail"]


def test_only_a_vault_field_or_a_databricks_key_has_a_name_to_standardize():
    assert entries.parse_entry("vault:[secret]ml/pinecone") is None
    assert entries.parse_entry("aws-sm:x#y") is None
    assert entries.parse_entry("vault:[https://v:8200/ns][secret]ml/p#f") == entries.Entry(
        "vault:[https://v:8200/ns][secret]ml/p#f",
        "vault",
        ("https://v:8200/ns", "secret", "ml/p"),
        "f",
    )
    assert entries.parse_entry("databricks:[h]s/k").place == ("h", "s")  # type: ignore[union-attr]


# --- References that are not moved ---------------------------------------------------------------------


def one_site(tmp_path, rel: str, text: str, reader: str, node: dict, line: int = 1):
    write_tree(tmp_path, {rel: text})
    document = {
        "nodes": [node],
        "edges": [
            {
                "kind": "reads",
                "src": f"file:{rel}",
                "dst": node["id"],
                "evidence": [{"reader": reader, "file": rel, "line": line}],
            }
        ],
    }
    return document


DBX = {
    "id": SCOPE_OLD,
    "kind": "databricks",
    "attrs": {"scope": "ml-scope", "key": "pinecone-api-key"},
}
SECRET = {
    "id": "vault:[secret]ml/pinecone",
    "kind": "vault",
    "attrs": {"form": "mount-key", "mount": "secret", "key": "ml/pinecone"},
}
FIELD = {
    "id": VAULT_OLD,
    "kind": "vault",
    "attrs": {"form": "mount-key", "mount": "secret", "key": "ml/pinecone", "field": "api_key"},
}
OLD_D, NEW_D = entries.parse_entry(SCOPE_OLD), entries.parse_entry(SCOPE_TWIN)
OLD_V, NEW_V = entries.parse_entry(VAULT_OLD), entries.parse_entry(VAULT_TWIN)
READ = 'r = c.secrets.kv.v2.read_secret_version(path="ml/pinecone")\n'


@pytest.mark.parametrize(
    ("rel", "text", "reader", "node", "old", "new", "why"),
    [
        (
            "a.py",
            "k = 'pinecone-api-key'; dbutils.secrets.get('ml-scope', k)\n",
            "python.store-read",
            DBX,
            OLD_D,
            NEW_D,
            "not written as a plain string",
        ),
        (
            "a.py",
            "dbutils.secrets.get('ml-scope', 'pinecone-' 'api-key')\n",
            "python.store-read",
            DBX,
            OLD_D,
            NEW_D,
            "not written as a plain string",
        ),
        (
            "a.py",
            "dbutils.secrets.get('ml-scope')\n",
            "python.store-read",
            DBX,
            OLD_D,
            NEW_D,
            "no dbutils.secrets.get call names it",
        ),
        (
            "a.py",
            "x = 1\n",
            "python.store-read",
            DBX,
            OLD_D,
            NEW_D,
            "no dbutils.secrets.get call names it",
        ),
        ("a.py", "def (:\n", "python.store-read", DBX, OLD_D, NEW_D, "the file does not parse"),
        ("a.py", "x = 1\n", "python.store-read", SECRET, OLD_V, NEW_V, "no one hvac read"),
        (
            "a.py",
            'r = c.secrets.kv.v1.read_secret(path="ml/pinecone")\n',
            "python.store-read",
            SECRET,
            OLD_V,
            NEW_V,
            "KV version is not the secret's",
        ),
        (
            "a.py",
            READ + "use(r)\n",
            "python.store-read",
            SECRET,
            OLD_V,
            NEW_V,
            "read in another way, at line 2",
        ),
        (
            "a.py",
            READ + "r = 2\n",
            "python.store-read",
            SECRET,
            OLD_V,
            NEW_V,
            "r is assigned again",
        ),
        (
            "a.py",
            READ + 'f = "api_key"\nr["data"]["data"][f]\n',
            "python.store-read",
            SECRET,
            OLD_V,
            NEW_V,
            "chosen by an expression",
        ),
        (
            "a.py",
            READ + 'r["data"]["data"]["api" "_key"]\n',
            "python.store-read",
            SECRET,
            OLD_V,
            NEW_V,
            "not written as a plain string",
        ),
        (
            "a.py",
            'use(c.secrets.kv.v2.read_secret_version(path="ml/pinecone"))\n',
            "python.store-read",
            SECRET,
            OLD_V,
            NEW_V,
            "neither subscripted nor kept",
        ),
        (
            "a.ctmpl",
            '{{ with secret "secret/data/ml/pinecone" }}{{ index .Data.data "api_key" }}{{ end }}\n',
            "vault.template-secret",
            SECRET,
            OLD_V,
            NEW_V,
            "read in another way: .Data.data",
        ),
        (
            "a.ctmpl",
            '{{ with secret "secret/data/ml/pinecone" }}{{ .Data.data.api_key }}\n',
            "vault.template-secret",
            SECRET,
            OLD_V,
            NEW_V,
            "is not closed",
        ),
        (
            "a.ctmpl",
            '{{ with secret "secret/data/ml/pinecone" }}{{ with secret "secret/data/other" }}{{ .Data.data.api_key }}{{ end }}{{ end }}\n',
            "vault.template-secret",
            SECRET,
            OLD_V,
            NEW_V,
            "another secret is read inside the block",
        ),
        (
            "a.ctmpl",
            "nothing\n",
            "vault.template-secret",
            SECRET,
            OLD_V,
            NEW_V,
            "no one `with secret` block",
        ),
        (
            "a.sh",
            "databricks secrets get-secret ml-scope pinecone-api-key pinecone-api-key\n",
            "shell.store-read",
            DBX,
            OLD_D,
            NEW_D,
            "not one plain word",
        ),
        (
            "a.sh",
            "databricks secrets get-secret other pinecone-api-key\n",
            "shell.store-read",
            DBX,
            OLD_D,
            NEW_D,
            "not one plain word",
        ),
        (
            "a.json",
            "{}\n",
            "databricks.secret-reference",
            DBX,
            OLD_D,
            NEW_D,
            "no {{secrets/...}} reference",
        ),
        (
            "a.yaml",
            "x: <path:other/data/ml/pinecone#api_key>\n",
            "avp.path-placeholder",
            FIELD,
            OLD_V,
            NEW_V,
            "no <path:...#field> placeholder",
        ),
        (
            "a.yaml",
            "key: ml/pinecone\n",
            "eso.external-secret",
            FIELD,
            OLD_V,
            NEW_V,
            "no one `property: api_key`",
        ),
        (
            "a.yaml",
            "key: ml/pinecone\n",
            "terraform.resource",
            FIELD,
            OLD_V,
            NEW_V,
            "terraform.resource's references are not edited",
        ),
        (
            "a.yaml",
            "key: ml/pinecone\n",
            "",
            FIELD,
            OLD_V,
            NEW_V,
            "this reader's references are not edited",
        ),
        (
            "a.yaml",
            "dataFrom: ml/pinecone\n",
            "eso.external-secret",
            SECRET,
            OLD_V,
            NEW_V,
            "it reads the whole secret",
        ),
    ],
)
def test_a_reference_written_another_way_is_listed_and_not_edited(
    tmp_path, rel, text, reader, node, old, new, why
):
    document = one_site(tmp_path, rel, text, reader, node)
    spans, manual = entries.edits(str(tmp_path), document, old, new)
    assert spans == []
    assert [(h.file, h.line) for h in manual] == [(rel, 1)] and why in manual[0].excerpt, manual


def test_a_file_that_cannot_be_read_or_is_not_utf_8_is_listed(tmp_path):
    document = one_site(tmp_path, "a.sh", "x\n", "shell.store-read", DBX)
    (tmp_path / "a.sh").write_bytes(b"\xff\xfe pinecone-api-key\n")
    assert entries.edits(str(tmp_path), document, OLD_D, NEW_D)[1] == [
        ManualHit("a.sh", 1, "the file is not UTF-8")
    ]
    (tmp_path / "a.sh").unlink()
    assert entries.edits(str(tmp_path), document, OLD_D, NEW_D)[1] == [
        ManualHit("a.sh", 1, "the file cannot be read")
    ]


def test_a_kv_1_read_and_a_yaml_item_are_found_where_they_are_written(tmp_path):
    kv1 = {
        "id": "vault:secret/ml/pinecone",
        "kind": "vault",
        "attrs": {"form": "path", "path": "secret/ml/pinecone"},
    }
    document = one_site(
        tmp_path,
        "a.py",
        'r = c.secrets.kv.v1.read_secret(path="ml/pinecone")\nv = r["data"]["api_key"]\n',
        "python.store-read",
        kv1,
    )
    spans, manual = entries.edits(str(tmp_path), document, OLD_V, NEW_V)
    assert manual == [] and [(s.line, s.old_text) for s in spans] == [(2, "api_key")]
    template = (
        '{{ with secret "secret/ml/pinecone" }}{{ if true }}{{ .Data.api_key }}{{ end }}{{ end }}\n'
    )
    document = one_site(tmp_path, "b.ctmpl", template, "vault.template-secret", kv1)
    spans, manual = entries.edits(str(tmp_path), document, OLD_V, NEW_V)
    assert manual == [] and [s.start_byte for s in spans] == [template.index("api_key")]
    csi = 'objects: |\n  - objectName: "pinecone"\n    secretPath: "secret/data/ml/pinecone"\n    secretKey: "api_key"\n  - objectName: "other"\n    secretKey: "api_key"\n'
    path_field = {
        "id": "vault:secret/data/ml/pinecone#api_key",
        "kind": "vault",
        "attrs": {"form": "path", "path": "secret/data/ml/pinecone", "field": "api_key"},
    }
    document = one_site(tmp_path, "c.yaml", csi, "csi.secret-provider-class", path_field, line=2)
    spans, manual = entries.edits(str(tmp_path), document, OLD_V, NEW_V)
    assert manual == [] and [(s.line, s.old_text) for s in spans] == [(4, "api_key")]
    # A reference to another secret, or by a path of no secret of this mount, is no reference to it.
    assert (
        entries.references(
            {
                "nodes": [
                    {
                        "id": "vault:x",
                        "kind": "vault",
                        "attrs": {"form": "path", "path": "other/data/x"},
                    },
                    {
                        "id": "y",
                        "kind": "vault",
                        "attrs": {"form": "mount-key", "mount": "secret", "key": "other"},
                    },
                    {"id": "z", "kind": "vault", "attrs": {}},
                ]
            },
            OLD_V,
        )
        == []
    )


# --- Verification --------------------------------------------------------------------------------------


def test_the_move_is_checked_after_the_edit(made, tmp_path):
    root, statement, probe = made
    plan = plan_of(root, statement, probe)
    with pytest.raises(NamingPlanError, match="is not a Vault field or a Databricks key"):
        _verify_entries(
            replace(plan, entries=(replace(plan.entries[0], old="aws-sm:x"),)), {}, {}, root, root
        )
    document = one_site(
        tmp_path,
        "a.sh",
        "databricks secrets get-secret ml-scope pinecone-api-key\n",
        "shell.store-read",
        DBX,
    )
    one = replace(plan, entries=plan.entries[:1])
    with pytest.raises(NamingPlanError, match=f"{SCOPE_OLD} is still referred to at a.sh:1"):
        _verify_entries(one, document, document, str(tmp_path), str(tmp_path))
    document["edges"][0]["evidence"][0]["reader"] = "other"
    with pytest.raises(NamingPlanError, match=f"{SCOPE_OLD} is still referred to at a.sh:1"):
        _verify_entries(one, document, document, str(tmp_path), str(tmp_path))
    empty: dict = {"nodes": [], "edges": []}
    with pytest.raises(
        NamingPlanError, match=f"the references to {SCOPE_TWIN} are not the ones moved"
    ):
        _verify_entries(one, empty, empty, str(tmp_path), str(tmp_path))
    nothing = replace(plan, entries=())
    changed = {
        "nodes": [],
        "edges": [
            {"kind": "reads", "src": "file:a", "dst": "x", "evidence": [{"file": "a", "line": 2}]}
        ],
    }
    with pytest.raises(
        NamingPlanError, match=r"changed beyond the references moved, at a:2 \(reads file:a -> x\)"
    ):
        _verify_entries(nothing, empty, changed, root, root)
    with pytest.raises(NamingPlanError, match="a new finding, unread on x"):
        _verify_entries(
            nothing, empty, {"edges": [], "gaps": [{"kind": "unread", "node": "x"}]}, root, root
        )


def test_an_entries_pull_request_says_what_moved(made):
    root, statement, probe = made
    plan = plan_of(root, statement, probe)
    calls: list[list[str]] = []

    def git(argv, env, cwd):
        if "show-ref" in argv:
            return 1, "", ""
        return 0, "https://github.com/org/app.git\n" if "remote.origin.url" in argv else "", ""

    def cli(argv, cwd):
        calls.append(list(argv))
        return 0, "https://github.com/org/app/pull/3\n", ""

    apply_plan(
        plan,
        approve=plan.digest(),
        root=root,
        probes=[probe],
        copies=copies_of(statement),
        create_pr=True,
        git=git,
        cli=cli,
    )
    title, body = calls[0][calls[0].index("--title") + 1], calls[0][calls[0].index("--body") + 1]
    assert (
        title
        == f"keylineage naming (entries of {LABEL}): move references to 2 standardized entries"
    )
    assert f"| `{SCOPE_OLD}` | `{SCOPE_TWIN}` | 4 |" in body
    assert "- `job.py` (4 span(s))" in body and "no reference left to an old entry" in body
    assert "Generated" not in body


def test_an_entry_with_a_reference_that_cannot_be_moved_is_not_planned_and_each_is_listed(made):
    root, statement, probe = made
    with open(f"{root}/job.py", "a") as handle:
        handle.write("use(resp)\n")
    plan = plan_of(root, statement, probe)
    assert [e.old for e in plan.entries] == [SCOPE_OLD]
    assert plan.entries_review == (
        ManualHit("job.py", 6, f"{VAULT_OLD}: a field of it is read in another way, at line 10"),
    )
    assert plan.skipped == (
        {
            "repository": "",
            "name": VAULT_OLD,
            "status": "blocked",
            "detail": f"1 reference(s) to it cannot be moved to {VAULT_TWIN}: each is listed for review",
        },
    )
    shown = render_plan(root, plan)
    assert "Review (1 reference(s) not edited; each keeps its entry from being planned):\n" in shown
    assert (
        f"  [ ] job.py:6  {VAULT_OLD}: a field of it is read in another way, at line 10\n" in shown
    )
    assert f"Skipped / blocked (1):\n  {VAULT_OLD}  [blocked] 1 reference(s)" in shown
    assert "A Vault twin" not in shown


def test_a_word_is_found_only_where_it_stands_alone_and_a_yaml_key_only_in_its_own_item(tmp_path):
    document = one_site(
        tmp_path,
        "a.sh",
        "databricks secrets get-secret ml-scope xpinecone-api-key pinecone-api-key\n",
        "shell.store-read",
        DBX,
    )
    spans, _ = entries.edits(str(tmp_path), document, OLD_D, NEW_D)
    assert [s.start_byte for s in spans] == [57]
    csi = '  - secretKey: "api_key"\n    objectName: "a"\n    secretPath: "secret/data/ml/pinecone"\n\n  - objectName: "b"\n    secretKey: "api_key"\n'
    path_field = {
        "id": "vault:secret/data/ml/pinecone#api_key",
        "kind": "vault",
        "attrs": {"form": "path", "path": "secret/data/ml/pinecone", "field": "api_key"},
    }
    document = one_site(tmp_path, "c.yaml", csi, "csi.secret-provider-class", path_field, line=3)
    spans, manual = entries.edits(str(tmp_path), document, OLD_V, NEW_V)
    assert manual == [] and [s.line for s in spans] == [1]
    # Evidence with no file or line is no site.
    document["edges"][0]["evidence"] = [{"reader": "x"}, {"file": "c.yaml", "line": 0}]
    assert entries.sites(document, entries.references(document, OLD_V)) == []


def test_only_a_sibling_key_a_listed_field_and_hvac_s_own_path_are_edited(tmp_path):
    eso = "      remoteRef:\n        key: ml/pinecone\n        property: other\n        nested:\n          property: api_key\n"
    document = one_site(tmp_path, "a.yaml", eso, "eso.external-secret", FIELD, line=2)
    assert (
        entries.edits(str(tmp_path), document, OLD_V, NEW_V)[1][0].excerpt
        == "no one `property: api_key` beside the reference"
    )
    document = one_site(
        tmp_path, "b.py", READ + 'r["metadata"]["data"]["api_key"]\n', "python.store-read", SECRET
    )
    assert (
        "read in another way, at line 2"
        in entries.edits(str(tmp_path), document, OLD_V, NEW_V)[1][0].excerpt
    )
    template = '{{ with secret "secret/data/ml/pinecone" }}{{ .Data.data.api_key.part }}{{ end }}\n'
    document = one_site(tmp_path, "c.ctmpl", template, "vault.template-secret", SECRET)
    assert (
        "read in another way: .Data.data.api_key.part"
        in entries.edits(str(tmp_path), document, OLD_V, NEW_V)[1][0].excerpt
    )
    # A probe's own node is the key in the store, not a reference the files make.
    listed = {
        "id": "databricks:[h]ml-scope/pinecone-api-key",
        "kind": "databricks",
        "attrs": {"workspace": "h", "scope": "ml-scope", "key": "pinecone-api-key"},
    }
    assert entries.references({"nodes": [listed]}, OLD_D) == []


def test_the_twin_gains_no_reference_left_for_review_and_only_an_old_entry_may_go_unread(
    made, tmp_path
):
    root, statement, probe = made
    plan = plan_of(root, statement, probe)
    one = replace(plan, entries=(replace(plan.entries[0], references=1),))
    write_tree(tmp_path, {"a.sh": f"databricks secrets get-secret ml-scope {TWIN}\nother\n"})
    twin = {"id": SCOPE_TWIN, "kind": "databricks", "attrs": {"scope": "ml-scope", "key": TWIN}}
    after = {
        "nodes": [twin],
        "edges": [
            {
                "kind": "reads",
                "src": "file:a.sh",
                "dst": SCOPE_TWIN,
                "evidence": [{"reader": "shell.store-read", "file": "a.sh", "line": 1}],
            },
            {
                "kind": "reads",
                "src": "file:a.sh",
                "dst": SCOPE_TWIN,
                "evidence": [{"reader": "other", "file": "a.sh", "line": 2}],
            },
        ],
    }
    empty: dict = {"nodes": [], "edges": []}
    with pytest.raises(
        NamingPlanError, match=f"the references to {SCOPE_TWIN} are not the ones moved"
    ):
        _verify_entries(one, empty, after, str(tmp_path), str(tmp_path))
    unread = {"edges": [], "gaps": [{"kind": "no-reference-read", "node": "databricks:[h]other/x"}]}
    with pytest.raises(
        NamingPlanError, match=r"a new finding, no-reference-read on databricks:\[h\]other/x"
    ):
        _verify_entries(replace(plan, entries=()), empty, unread, root, root)


def test_a_read_an_audit_log_shows_is_no_reference_to_move(tmp_path):
    document = one_site(tmp_path, "a.yaml", "key: ml/pinecone\n", "vault.audit-log", SECRET)
    document["edges"][0]["kind"] = "read-at-runtime"
    assert entries.edits(str(tmp_path), document, OLD_V, NEW_V) == ([], [])


def test_the_twins_a_rotation_names_are_found_under_the_default_policy(made):
    # `rotate plan --link-names` with no policy file names the twin PINECONE__DEFAULT__PROJECT_EDITOR: the
    # default policy, which declares no provider, takes it for a standardized name too.
    root, statement, probe = made
    document = scan(root, (), [probe], "vault", (), copies_of(statement))
    pairs, skipped = entries.twins(document, LABEL, load_policy_bytes(b"[naming]\n"))
    assert sorted((old.spec, twin.spec) for old, twin in pairs) == [(SCOPE_OLD, SCOPE_TWIN), (VAULT_OLD, VAULT_TWIN)]  # fmt: skip
    assert skipped == []
