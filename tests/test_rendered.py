"""A chart's rendered copy (`--rendered CHART=FILE`): its templates read through what Helm wrote.

The renders here are as `helm template` writes them (Helm 4.3.2: `---`, `# Source: NAME/templates/X`,
the manifest), checked against the real tool on the sample's chart.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest
from conftest import edges, write_tree

from keylineage import rendered, unbind
from keylineage.audit import audit
from keylineage.cli import main
from keylineage.probes import load
from keylineage.scan import scan, to_json

EXAMPLES = Path(__file__).parent.parent / "examples"
WORKER = """apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ .Release.Name }}-worker
spec:
  template:
    metadata:
      annotations:
        vault.hashicorp.com/agent-inject: "true"
        vault.hashicorp.com/agent-inject-secret-batch: {{ .Values.batchSecret | quote }}
    spec:
      containers:
        - name: worker
          image: registry.example.internal/worker:1
"""
RENDER = """---
# Source: jobs/templates/worker.yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: jobs-worker
spec:
  template:
    metadata:
      annotations:
        vault.hashicorp.com/agent-inject: "true"
        vault.hashicorp.com/agent-inject-secret-batch: "secret/data/ml/batch"
    spec:
      containers:
        - name: worker
          image: registry.example.internal/worker:1
"""
CRON = "apiVersion: batch/v1\nkind: CronJob\nmetadata:\n  name: {{ .Release.Name }}-cron\n"


def chart(root: Path, **templates: str) -> str:
    return write_tree(
        root,
        {
            "jobs/Chart.yaml": "apiVersion: v2\nname: jobs\nversion: 0.1.0\n",
            "jobs/values.yaml": "batchSecret: secret/data/ml/batch\n",
            **{f"jobs/templates/{name}.yaml": text for name, text in templates.items()},
        },
    )


def render(path: Path, text: str = RENDER) -> rendered.Render:
    path.write_text(text)
    return rendered.load(f"jobs={path}")


def test_a_template_not_parsed_is_read_through_its_render(tmp_path):
    root = chart(tmp_path / "tree", worker=WORKER)
    before = scan(root)
    assert [n["kind"] for n in before["notes"]] == ["template-not-parsed"]
    assert not [e for e in edges(before, "mentions") if e["dst"] == "vault:secret/data/ml/batch"]

    given = render(tmp_path / "prod.yaml")
    after = scan(root, renders=[given])
    assert after["notes"] == []
    (edge,) = [e for e in edges(after, "mentions") if e["dst"] == "vault:secret/data/ml/batch"]
    place = f"jobs/templates/worker.yaml#rendered:{given.sha256[:12]}"
    assert edge["src"] == f"file:{place}"
    # The place is the render's own line, and the text is what Helm wrote there.
    assert [(e["file"], e["line"]) for e in edge["evidence"]] == [(place, 12)]
    assert (
        RENDER.split("\n")[11].strip().startswith("vault.hashicorp.com/agent-inject-secret-batch")
    )
    assert after["stated"]["rendered"] == [
        {"chart": "jobs", "sha256": hashlib.sha256(RENDER.encode()).hexdigest()}
    ]
    assert str(tmp_path) not in to_json(after)  # the render's path is not kept


def test_a_template_the_render_has_nothing_from_keeps_its_note(tmp_path):
    root = chart(tmp_path / "tree", worker=WORKER, cron=CRON)
    after = scan(root, renders=[render(tmp_path / "prod.yaml")])
    assert [(n["file"], n["kind"]) for n in after["notes"]] == [
        ("jobs/templates/cron.yaml", "template-not-parsed")
    ]


def test_a_hidden_secret_is_read_from_nothing_and_its_template_stays_unread(tmp_path):
    secret = "apiVersion: v1\nkind: Secret\nmetadata:\n  name: {{ .Release.Name }}-secret\n"
    hidden = (
        RENDER
        + "---\n# Source: jobs/templates/secret.yaml\n# HIDDEN: The Secret output has been suppressed\n"
    )
    root = chart(tmp_path / "tree", worker=WORKER, secret=secret)
    after = scan(root, renders=[render(tmp_path / "prod.yaml", hidden)])
    assert [n["file"] for n in after["notes"]] == ["jobs/templates/secret.yaml"]


@pytest.mark.parametrize(
    ("source", "why"),
    [
        ("other/templates/worker.yaml", "not a template of the chart jobs at jobs"),
        ("jobs/../../etc/x.yaml", "not a template of the chart jobs at jobs"),
        ("jobs", "not a template of the chart jobs at jobs"),
        ("jobs/templates/gone.yaml", "its template is not one read in this tree"),
    ],
)
def test_a_document_that_is_not_of_a_template_read_here_is_unresolved(tmp_path, source, why):
    root = chart(tmp_path / "tree", worker=WORKER)
    text = RENDER + f"---\n# Source: {source}\napiVersion: v1\nkind: ConfigMap\n"
    given = render(tmp_path / "prod.yaml", text)
    after = scan(root, renders=[given])
    (found,) = [u for u in after["unresolved"] if u["reader"] == "helm.rendered"]
    assert (found["file"], found["line"], found["reader"], found["reason"]) == (
        f"jobs/Chart.yaml#rendered:{given.sha256[:12]}",
        18,
        "helm.rendered",
        why,
    )
    assert after["notes"] == []  # the worker's document was still read


def test_a_chart_with_no_name_places_none_of_its_documents(tmp_path):
    root = write_tree(
        tmp_path / "tree", {"jobs/Chart.yaml": "", "jobs/templates/worker.yaml": WORKER}
    )
    after = scan(root, renders=[render(tmp_path / "prod.yaml")])
    assert [u["reason"] for u in after["unresolved"] if u["reader"] == "helm.rendered"] == [
        "not a template of the chart  at jobs"
    ]


@pytest.mark.parametrize(
    ("stated", "said"),
    [
        ("jobs", "--rendered takes CHART=FILE"),
        ("=prod.yaml", "--rendered takes CHART=FILE"),
        ("..=prod.yaml", "--rendered takes CHART=FILE"),
        ("../x=prod.yaml", "--rendered takes CHART=FILE"),
        ("jobs=", "--rendered takes CHART=FILE"),
    ],
)
def test_what_is_not_chart_equals_file_is_refused(stated, said):
    with pytest.raises(ValueError, match=said):
        rendered.parse(stated)


def test_a_file_that_is_not_a_render_is_refused(tmp_path):
    (tmp_path / "plain.yaml").write_text("apiVersion: v1\nkind: ConfigMap\n")
    with pytest.raises(ValueError, match="has no `# Source:` line"):
        rendered.load(f"jobs={tmp_path / 'plain.yaml'}")
    (tmp_path / "latin.yaml").write_bytes(b"# Source: jobs/templates/a.yaml\n\xff\n")
    with pytest.raises(ValueError, match="is not UTF-8 text"):
        rendered.load(f"jobs={tmp_path / 'latin.yaml'}")
    (tmp_path / "big.yaml").write_bytes(b"#" * (rendered.MAX_BYTES + 1))
    with pytest.raises(ValueError, match="is larger than a render can be"):
        rendered.load(f"jobs={tmp_path / 'big.yaml'}")


def test_a_render_of_a_chart_not_in_the_tree_or_two_of_one_chart_are_refused(tmp_path):
    root = chart(tmp_path / "tree", worker=WORKER)
    given = render(tmp_path / "prod.yaml")
    with pytest.raises(ValueError, match="nowhere is not a chart read in this tree"):
        scan(root, renders=[rendered.Render("nowhere", given.path, given.text, given.sha256)])
    with pytest.raises(ValueError, match="one render of each chart at most"):
        scan(root, renders=[given, given])


def test_the_sample_s_render_reads_its_chart_the_same_with_each_place_in_the_render():
    """Every template of the sample's chart is plain, so its render says the same: read once, never twice."""
    sample, probe = EXAMPLES / "sample", load(str(EXAMPLES / "sample.vault-probe.json"))
    given = rendered.load(f"chart={EXAMPLES / 'sample.chart-rendered.yaml'}")
    plain = scan(str(sample), probes=[probe], avp_backend="vault")
    through = scan(str(sample), probes=[probe], avp_backend="vault", renders=[given])

    def gaps(document: dict) -> set[tuple[str, str]]:
        return {(g["kind"], g["node"]) for g in document["gaps"]}

    assert gaps(through) == gaps(
        plain
    )  # a store read twice would be ambiguous, and its entries dead
    places = {e["file"] for edge in through["edges"] for e in edge.get("evidence", [])}
    assert not [p for p in places if p.startswith("chart/templates/") and "#rendered:" not in p]
    assert f"chart/templates/externalsecret.yaml{given.tag}" in places


def test_the_command_line_names_the_render_by_its_file_and_a_saved_graph_takes_none(
    tmp_path, capsys
):
    root = chart(tmp_path / "tree", worker=WORKER)
    path = tmp_path / "prod.yaml"
    path.write_text(RENDER)
    assert main(["scan", root, "--rendered", f"jobs={path}"]) == 0
    out = capsys.readouterr().out
    assert f"{path}:12 (rendered from jobs/templates/worker.yaml)" in out
    graph = tmp_path / "graph.json"
    assert main(["scan", root, "--rendered", f"jobs={path}", "--json", str(graph)]) == 0
    capsys.readouterr()
    assert main(["audit", str(graph), "--rendered", f"jobs={path}"]) == 1
    assert "already made" in capsys.readouterr().err
    assert main(["who-uses", root, "vault:secret/data/ml/batch", "--rendered", f"jobs={path}"]) == 0
    assert f"{path}:12 (rendered from jobs/templates/worker.yaml)" in capsys.readouterr().out


def test_text_is_left_as_it_is_with_no_render_or_one_of_another_run():
    text = "a jobs/templates/worker.yaml#rendered:0123456789ab:12 b"
    assert rendered.shown(text, []) == text
    other = rendered.Render("jobs", "x.yaml", "", "f" * 64)
    assert rendered.shown(text, [other]) == text
    mine = rendered.Render("jobs", "x.yaml", "", "0123456789ab" + "0" * 52)
    assert (
        rendered.shown(text, [mine]) == "a x.yaml:12 (rendered from jobs/templates/worker.yaml) b"
    )
    assert rendered.shown("plain", [mine]) == "plain"


def test_a_binding_in_a_render_is_never_patched(tmp_path):
    document = {
        "edges": [
            {
                "kind": "env",
                "dst": "k8s-secret:jobs:_/s#k",
                "name": "OLD_KEY",
                "evidence": [
                    {"file": "jobs/templates/worker.yaml#rendered:0123456789ab", "line": 12}
                ],
            }
        ],
        "gaps": [{"kind": "bound-not-named", "node": "k8s-secret:jobs:_/s#k", "name": "OLD_KEY"}],
    }
    diff, refused = unbind.patch(str(tmp_path), document)
    assert diff == ""
    assert refused == [
        "jobs/templates/worker.yaml#rendered:0123456789ab:12 OLD_KEY (k8s-secret:jobs:_/s#k): not patched: it is in a chart's render; change jobs/templates/worker.yaml by hand"
    ]


def test_the_audit_of_a_render_says_the_worker_s_secret_is_used(tmp_path):
    root = chart(tmp_path / "tree", worker=WORKER)
    text = audit(scan(root, renders=[render(tmp_path / "prod.yaml")]))
    assert "vault:secret/data/ml/batch" in text and "could not be read in full" not in text


def test_a_workspace_names_a_render_from_its_own_folder(tmp_path, capsys, monkeypatch):
    root = chart(tmp_path / "tree", worker=WORKER)
    (tmp_path / "renders").mkdir()
    (tmp_path / "renders" / "prod.yaml").write_text(RENDER)
    (tmp_path / "keylineage.toml").write_text(
        'keylineage = "workspace"\nversion = 1\nroot = "tree"\nrendered = ["jobs=renders/prod.yaml"]\n'
    )
    monkeypatch.chdir(root)  # the render's file is from the workspace's folder, not from here
    assert main(["scan", str(tmp_path / "keylineage.toml"), "--json", "-"]) == 0
    by_file = capsys.readouterr().out
    assert (
        main(
            [
                "scan",
                root,
                "--json",
                "-",
                "--rendered",
                f"jobs={tmp_path / 'renders' / 'prod.yaml'}",
            ]
        )
        == 0
    )
    assert by_file == capsys.readouterr().out and '"rendered"' in by_file
    (tmp_path / "bad.toml").write_text(
        'keylineage = "workspace"\nversion = 1\nroot = "tree"\nrendered = ["jobs"]\n'
    )
    assert main(["scan", str(tmp_path / "bad.toml")]) == 1
    assert "--rendered takes CHART=FILE" in capsys.readouterr().err
