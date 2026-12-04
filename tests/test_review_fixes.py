"""Guarantees added after the first review: each test is the reproduction of a defect that was found."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from conftest import edges, write_tree
from remote_fakes import GITHUB, GITLAB, FakeCli, FakeHost, github_host, github_repo

from keylineage import views
from keylineage.cli import main
from keylineage.diagram import MERMAID_MAX_EDGES, label, markdown, mermaid
from keylineage.model import MARKER_PREFIX
from keylineage.remote import api as remote_api
from keylineage.remote import fetch as remote_fetch
from keylineage.remote.api import Client, RemoteError
from keylineage.remote.fetch import clones_under
from keylineage.remote.inventory import summary as inventory_summary
from keylineage.remote.inventory import to_document
from keylineage.report import explain, summary
from keylineage.scan import scan, to_json

SAMPLE = Path(__file__).parent.parent / "examples" / "sample"


# --- No value beside a computed template ---------------------------------------------------------


@pytest.mark.parametrize(
    ("line", "quoted"),
    [
        (
            'db = "{{ with secret $path }}{{ .Data.pw }}{{ end }}" api_key = "PLANTED-VALUE"',
            "{{ with secret $path }}",
        ),
        (
            '{{- with secret (printf "kv/%s" .env) -}}PLANTED-VALUE{{- end }}',
            '{{- with secret (printf "kv/%s" .env) -}}',
        ),
        ("{{ range secret $p }} PLANTED-VALUE", "{{ range secret $p }}"),
        # An action that never closes on its line: only the words that mark it are quoted.
        ("{{ with secret $path PLANTED-VALUE", "{{ with secret"),
    ],
)
def test_a_computed_template_is_quoted_to_its_closing_braces_and_no_further(tmp_path, line, quoted):
    (tmp_path / "app.ctmpl").write_text(line + "\n", encoding="utf-8")
    document = scan(str(tmp_path))

    assert [u["text"] for u in document["unresolved"]] == [quoted]
    assert "PLANTED-VALUE" not in to_json(document)


# --- keylineage never reads what it wrote -------------------------------------------------------------


def test_scanning_a_tree_that_holds_its_own_graph_gives_the_same_graph_every_time(tmp_path, capsys):
    (tmp_path / "job.json").write_text(
        '{"env": "{{secrets/ml-scope/pinecone}}"}\n', encoding="utf-8"
    )
    graph = tmp_path / "graph.json"
    runs = []
    for _ in range(3):
        assert main(["scan", str(tmp_path), "--json", str(graph)]) == 0
        runs.append(json.loads(graph.read_text(encoding="utf-8")))
    capsys.readouterr()

    assert runs[0]["files"] == {"read": 1} and runs[0]["notes"] == []
    assert runs[1] == runs[2]
    assert runs[1]["edges"] == runs[0]["edges"] and runs[1]["files"] == {"read": 1}
    assert runs[1]["notes"] == [
        {
            "file": "graph.json",
            "kind": "keylineage-output",
            "detail": "a document keylineage wrote; not read as input",
        }
    ]


def test_only_a_whole_document_keylineage_writes_is_set_aside_with_whichever_line_endings_it_was_saved(
    tmp_path,
):
    # A file that only starts as one is read: set aside, what is in it would go unseen (the review of 2026-11-29).
    graph = to_json(scan(str(SAMPLE)))
    files = {
        "app.py": '{\n  "$keylineage": 1\n}\nimport os\nkey = os.environ["LIVE_KEY"]\n',
        "other.json": '{\n  "$keylineage": "not-ours", "x": "{{resolve:secretsmanager:app/hidden}}"\n}\n',
        "list.json": '{\n  "$keylineage": "graph"\n}\n[1]',
        "saved.json": graph.replace("\n", "\r\n"),
    }
    for rel, text in files.items():
        (tmp_path / rel).write_bytes(text.encode())
    document = scan(str(tmp_path))
    assert [(n["file"], n["kind"]) for n in document["notes"]] == [
        ("saved.json", "keylineage-output")
    ]
    assert "env:.:LIVE_KEY" in {n["id"] for n in document["nodes"]} and "aws-sm:app/hidden" in {
        n["id"] for n in document["nodes"]
    }
    assert not any(n["id"].startswith("databricks:") for n in document["nodes"])


def test_every_document_keylineage_writes_starts_with_its_marker():
    graph = to_json(scan(str(SAMPLE)))
    inventory = to_json(to_document([]))

    assert graph.startswith(MARKER_PREFIX + '"graph"')
    assert inventory.startswith(MARKER_PREFIX + '"inventory"')
    assert json.loads(graph)["view"] == "operator"


def test_a_json_file_that_only_resembles_one_is_still_read(tmp_path):
    (tmp_path / "a.json").write_text(
        '{"$keylineage": "graph", "env": "{{secrets/s/k}}"}\n', encoding="utf-8"
    )
    (tmp_path / "b.json").write_text(
        '{\n  "schema": "1.0",\n  "env": "{{secrets/s/k2}}"\n}\n', encoding="utf-8"
    )

    assert [n["id"] for n in scan(str(tmp_path))["nodes"] if n["kind"] == "databricks"] == [
        "databricks:s/k",
        "databricks:s/k2",
    ]


# --- A directory name may hold any character -----------------------------------------------------


def test_a_number_sign_in_a_directory_name_does_not_split_a_secret_from_its_key(tmp_path):
    write_tree(
        tmp_path,
        {
            "C#/pod.yaml": """
            apiVersion: v1
            kind: Pod
            metadata:
              name: p
            spec:
              containers:
                - name: c
                  env:
                    - name: TOKEN
                      valueFrom:
                        secretKeyRef: {name: app, key: token}
            """,
            "C#/es.yaml": """
            apiVersion: external-secrets.io/v1beta1
            kind: ExternalSecret
            metadata:
              name: app
            spec:
              secretStoreRef: {name: s}
              dataFrom:
                - extract: {key: ml/app}
            """,
        },
    )
    document = scan(str(tmp_path))

    # The whole Secret is filled, so the key a workload reads is not a gap.
    assert document["gaps"] == []
    assert (
        "env TOKEN  ->  k8s-secret:C#:_/app#token  ->  external:C#:SecretStore/s:ml/app"
        in summary(document)
    )
    assert "    filled from  external:C#:SecretStore/s:ml/app\n" in (
        explain(document, "app#token") or ""
    )


# --- A saved graph is checked before it is used ------------------------------------------------------


@pytest.mark.parametrize(
    ("graph", "message"),
    [
        ({"nodes": [1]}, "nodes are not as keylineage writes them"),
        ({"nodes": {"id": "x"}}, "nodes are not as keylineage writes them"),
        ({"nodes": [{"id": "x"}]}, "nodes are not as keylineage writes them"),
        ({"nodes": [{"id": 7, "kind": "vault"}]}, "nodes are not as keylineage writes them"),
        ({"edges": [{"kind": "x"}]}, "edges are not as keylineage writes them"),
        ({"edges": ["a"]}, "edges are not as keylineage writes them"),
        (
            {"edges": [{"src": "a", "dst": "b", "kind": "k", "evidence": "x"}]},
            "evidence is not as keylineage writes it",
        ),
        (
            {"edges": [{"src": "a", "dst": "b", "kind": "k", "evidence": [1]}]},
            "evidence is not as keylineage writes it",
        ),
        ({"gaps": [1]}, "gaps are not as keylineage writes them"),
        ({"gaps": [{}]}, "gaps are not as keylineage writes them"),
        ({"gaps": [{"kind": "k", "node": ["x"]}]}, "gaps are not as keylineage writes them"),
        (
            {"nodes": [{"id": "x", "kind": "vault", "attrs": []}]},
            "attrs are not as keylineage writes them",
        ),
        (
            {"edges": [{"src": "a", "dst": "b", "kind": "k", "attrs": "x"}]},
            "attrs are not as keylineage writes them",
        ),
        ({"repositories": 3}, "repositories are not as keylineage writes them"),
        ({"repositories": [1]}, "repositories are not as keylineage writes them"),
        ({"stated": []}, "stated links are not as keylineage writes them"),
        ({"stated": {"deploys": "x"}}, "stated links are not as keylineage writes them"),
        ({"stated": {"deploys": [1]}}, "stated links are not as keylineage writes them"),
        ({"probes": [1]}, "probes are not as keylineage writes them"),
        ({"unresolved": "x"}, "unresolved are not as keylineage writes them"),
        ({"notes": [[]]}, "notes are not as keylineage writes them"),
        ({"files": 3}, "files are not as keylineage writes them"),
    ],
)
def test_a_saved_graph_of_the_wrong_shape_is_an_error_not_a_traceback(
    tmp_path, capsys, graph, message
):
    path = tmp_path / "graph.json"
    path.write_text(json.dumps({"$keylineage": "graph", "schema": "1.0"} | graph), encoding="utf-8")

    for command in (
        ["explain", str(path), "x"],
        ["diagram", str(path)],
        ["audit", str(path)],
        ["ui", str(path), "--out", str(tmp_path / "page.html")],
    ):
        assert main(command) == 1
        assert message in capsys.readouterr().err
    assert not (tmp_path / "page.html").exists()


def test_a_saved_graph_of_the_right_shape_with_odd_things_in_it_is_still_read(tmp_path, capsys):
    odd = {
        "$keylineage": "graph",
        "schema": "1.0",
        "repositories": ["a"],
        "stated": {"avp_backend": ["x"], "deploys": [{}]},
        "probes": [{"kind": ["x"], "complete": "yes"}],
        "nodes": [
            {"id": "vault:x", "kind": "vault", "attrs": {"unit": ["u"]}},
            {"id": "k8s-secret:u:_/s#k", "kind": "k8s-secret"},
        ],
        "edges": [
            {
                "src": "file:a",
                "dst": "vault:x",
                "kind": "mentions",
                "name": ["n"],
                "attrs": {"how": 7},
                "evidence": [{"file": ["f"], "line": ["l"]}, {"line": "9"}, {}],
            },
            {
                "src": "w",
                "dst": "k8s-secret:u:_/s#k",
                "kind": "env",
                "name": {"n": 1},
                "evidence": [{"file": 3, "line": 2.5}],
            },
        ],
        "gaps": [
            {
                "kind": "bound-not-named",
                "node": "vault:x",
                "name": ["n"],
                "repository": {"r": 1},
                "written": ["w"],
            },
            {"kind": "no-consumer-read", "node": "nowhere"},
        ],
        "notes": [{"kind": "bindings-not-compared", "file": ["f"], "detail": {"d": 1}}],
    }
    path = tmp_path / "graph.json"
    path.write_text(json.dumps(odd), encoding="utf-8")

    for command in (
        ["audit", str(path)],
        ["audit", str(path), "--repository", "a"],
        ["explain", str(path), "vault"],
        ["diagram", str(path)],
    ):
        assert main(command) == 0, command
        assert capsys.readouterr().err == ""


def test_a_graph_with_only_its_schema_is_an_empty_graph(tmp_path, capsys):
    path = tmp_path / "graph.json"
    path.write_text('{"$keylineage": "graph", "schema": "1.0"}', encoding="utf-8")

    assert main(["explain", str(path), "x"]) == 1
    assert "no node id contains" in capsys.readouterr().err


# --- A link's tail is plain before a tool sees it -----------------------------------------------------


@pytest.mark.parametrize(
    "tail",
    [
        "--paginate",
        "-X",
        "--hostname=evil.example",
        "repos/{owner}/{repo}/commits",
        "user/repos?page={n}",
        "projects/:fullpath/releases",
        "projects?cursor=a:b",
        "user repos",
        "user/repos?page=2\nX: y",
        "user/repos#fragment",
        "user/$(id)",
        "user/`id`",
        "user;id",
        "user|id",
        "café",
        "x" * 4001,
        "",
    ],
)
def test_a_link_whose_tail_a_tool_could_misread_is_refused(tail):
    for source in (GITHUB, GITLAB):
        host = FakeHost()
        with pytest.raises(RemoteError, match="refusing a link"):
            Client(source, host).get(f"{source.api_base}/{tail}")
        assert host.requests == []


@pytest.mark.parametrize(
    "tail",
    [
        "user",
        "user/repos?per_page=100&sort=pushed&direction=desc&page=2",
        "repos/acme/.github/commits?author=j.doe_acme&per_page=1",
        "repos/acme/a%20b/commits?author=o%26x%3D1",
        "projects?id_after=42&membership=true&order_by=id&pagination=keyset&per_page=100",
        "users/7/contributed_projects?cursor=eyJpZCI6IjQyIn0%3D",
        "repositories/1300192/issues?page=2",
        "a-b/c~d/e,f/g@h/i+j",
    ],
)
def test_the_links_the_hosts_really_send_are_accepted(tail):
    host = FakeHost()
    Client(GITHUB, host).get(f"https://api.github.com/{tail}")

    assert host.requests == [f"https://api.github.com/{tail}"]


# --- Clones left in the work folder are named --------------------------------------------------------


def test_clones_under_a_work_folder_are_found_without_looking_inside_them(tmp_path):
    for path in (
        "github.com/acme/api/.git",
        "gitlab.com/g/sub/p/.git",
        "github.com/acme/api/vendor/x/.git",
        "github.com/acme/notes",
    ):
        (tmp_path / path).mkdir(parents=True)
    (tmp_path / "gitlab.com" / "g" / "worktree").mkdir()
    (tmp_path / "gitlab.com" / "g" / "worktree" / ".git").write_text(
        "gitdir: elsewhere\n", encoding="utf-8"
    )
    os.symlink(tmp_path / "github.com", tmp_path / "linked")

    assert clones_under(str(tmp_path)) == [
        "github.com/acme/api",
        "gitlab.com/g/sub/p",
        "gitlab.com/g/worktree",
    ]
    assert clones_under(str(tmp_path / "missing")) == []
    assert clones_under(str(tmp_path / "github.com" / "acme" / "api")) == ["."]


def test_clones_deeper_than_the_bound_are_not_searched_for(tmp_path, monkeypatch):
    (tmp_path / "a" / "b" / "c" / ".git").mkdir(parents=True)
    monkeypatch.setattr(remote_fetch, "MAX_WORK_DEPTH", 2)
    assert clones_under(str(tmp_path)) == []

    monkeypatch.setattr(remote_fetch, "MAX_WORK_DEPTH", 3)
    assert clones_under(str(tmp_path)) == ["a/b/c"]


def test_a_clone_this_run_did_not_choose_is_named_in_the_inventory_and_the_summary(
    tmp_path, monkeypatch, capsys
):
    config = tmp_path / "sources.toml"
    config.write_text('[[source]]\nkind = "github"\nhost = "github.com"\n', encoding="utf-8")
    host = github_host(
        [github_repo("acme/api"), github_repo("acme/old", archived=True)], {"acme/api": True}
    )
    monkeypatch.setattr(remote_api, "run_cli", FakeCli(host))

    def fake_git(argv, env, cwd):
        if "clone" in argv:
            os.makedirs(os.path.join(argv[-1], ".git"))
        return 0, "c" * 40, ""

    monkeypatch.setattr(remote_fetch, "run_git", fake_git)
    into = tmp_path / "work"
    # acme/old was fetched on an earlier day, before it was archived.
    (into / "github.com" / "acme" / "old" / ".git").mkdir(parents=True)

    assert main(["repos", "fetch", str(config), "--into", str(into)]) == 0
    out = capsys.readouterr().out
    document = json.loads((into / "keylineage-inventory.json").read_text(encoding="utf-8"))

    assert document["unlisted"] == ["github.com/acme/old"]
    assert [r["directory"] for r in document["repositories"]] == ["github.com/acme/api"]
    assert (
        "In the work folder but not chosen this time (1); a scan still reads them\n  github.com/acme/old\n"
        in out
    )

    assert main(["repos", "list", str(config), "--json", "-"]) == 0
    assert json.loads(capsys.readouterr().out)["unlisted"] == []


def test_the_inventory_summary_has_no_unlisted_section_when_there_is_nothing():
    assert "not chosen" not in inventory_summary(to_document([]))
    assert "x/y" in inventory_summary(to_document([], unlisted=["x/y"]))


# --- The diagram ----------------------------------------------------------------------------------


def test_the_sample_diagram_is_the_recorded_page():
    actual = markdown(scan(str(SAMPLE)))
    golden = SAMPLE.parent / "sample.diagram.md"
    if os.environ.get("KEYLINEAGE_UPDATE_GOLDEN"):
        golden.write_text(actual, encoding="utf-8")

    assert actual == golden.read_text(encoding="utf-8")


def test_the_chart_names_each_node_once_and_draws_each_edge(tmp_path):
    document = scan(str(SAMPLE))
    chart = mermaid(document)
    lines = chart.splitlines()

    assert lines[0] == "flowchart LR"
    declared = [line.split("[")[0].strip() for line in lines if line.startswith("    n")]
    assert len(declared) == len(set(declared)) == len(document["nodes"])
    arrows = [line for line in lines if "-->" in line or "-.->" in line]
    assert len(arrows) == len(document["edges"])
    assert sum("-.->" in line for line in arrows) == len(edges(document, "part-of"))
    assert '  subgraph azure["Azure Key Vault"]' in lines and "  end" in lines
    assert any('-->|"env PINECONE_API_KEY"|' in line for line in lines)


def test_text_from_a_tree_cannot_become_chart_syntax(tmp_path):
    assert label('a"b<c>d#e`f&g') == "a#quot;b#lt;c#gt;d#35;e#96;f#38;g"
    assert label("line\nbreak\x1b[0m") == "line break [0m"
    assert len(label("x" * 500)) == 200

    write_tree(tmp_path, {'odd "] --> evil/job.yaml': "a: '{{secrets/s/k}}'\n"})
    chart = mermaid(scan(str(tmp_path)))

    assert 'n2["odd #quot;] --#gt; evil/job.yaml"]' in chart
    assert chart.count("-->") == 1


def test_a_page_says_when_mermaid_may_not_draw_it_and_lists_gaps_and_what_was_not_resolved():
    many = {
        "files": {"read": 2},
        "nodes": [
            {"id": "file:a", "kind": "file", "attrs": {"path": "a"}},
            {"id": "vault:x", "kind": "vault", "attrs": {}},
        ],
        "edges": [{"src": "file:a", "dst": "vault:x", "kind": "mentions", "name": ""}]
        * (MERMAID_MAX_EDGES + 1)
        + [{"src": "file:a", "dst": "gone", "kind": "mentions"}],
        "gaps": [{"node": f"k8s-secret:.:_/s{i}", "detail": "nothing fills it"} for i in range(52)],
        "unresolved": [{"file": "a.yaml", "line": 3, "reason": "computed"}],
    }
    page = markdown(many, title="Secrets\nin this repo")

    assert page.startswith(
        "<!-- Generated by keylineage. Do not edit by hand: run `keylineage diagram` again. -->\n\n# Secrets in this repo\n"
    )
    assert "2 files read, 1 store entries, 52 gaps, 1 unresolved." in page
    assert f"> This chart has {MERMAID_MAX_EDGES + 2} links" in page and "may not render" in page
    # An edge to a node that is not in the graph is not drawn.
    assert page.count('-->|"mentions"|') == MERMAID_MAX_EDGES + 1
    assert "- `k8s-secret:.:_/s0`: nothing fills it\n" in page and "- and 2 more\n" in page
    assert "## Not resolved\n\n- `a.yaml:3`: computed\n" in page

    small = markdown({"nodes": [], "edges": []})
    assert (
        "may not render" not in small and "## Gaps" not in small and "## Not resolved" not in small
    )
    assert "```mermaid\nflowchart LR\n```\n" in small


def test_the_diagram_command_prints_or_writes_the_page(tmp_path, capsys):
    assert main(["diagram", str(SAMPLE), "--exclude", "argo/**", "--title", "Our secrets"]) == 0
    printed = capsys.readouterr().out
    assert printed == markdown(scan(str(SAMPLE), exclude=["argo/**"]), "Our secrets")

    graph, out = tmp_path / "graph.json", tmp_path / "SECRETS.md"
    assert main(["scan", str(SAMPLE), "--json", str(graph)]) == 0
    assert main(["diagram", str(graph), "--out", str(out)]) == 0
    capsys.readouterr()
    assert out.read_text(encoding="utf-8") == markdown(scan(str(SAMPLE)))
    # A page kept in a repository is Markdown, which the scan does not read.
    (tmp_path / "job.json").write_text('{"e": "{{secrets/s/k}}"}', encoding="utf-8")
    assert scan(str(tmp_path))["files"] == {"read": 1}


# --- Seams for the top-down view ----------------------------------------------------------------------


def test_the_enterprise_view_is_named_and_not_built():
    names = [source.name for source in views.ENTERPRISE_SOURCES]

    assert names == [
        "repositories.organisation",
        "stores.entries",
        "stores.access",
        "stores.audit",
        "identities.owners",
    ]
    assert len(set(names)) == len(names) and all(
        s.reads and s.closes for s in views.ENTERPRISE_SOURCES
    )
    assert views.VIEWS == ("operator", "enterprise")
    for name in names:
        with pytest.raises(views.NotBuilt, match=f"the enterprise view of {name} is not built"):
            views.collect(name)
    with pytest.raises(ValueError, match=r"no enterprise source is named stores\.values"):
        views.collect("stores.values")
    with pytest.raises(ValueError, match="view must be one of operator, enterprise"):
        views.collect("stores.entries", view="root")
    with pytest.raises(views.NotBuilt):
        views.merge({}, {})
    assert issubclass(views.NotBuilt, NotImplementedError)


@pytest.mark.parametrize("read", ["\x1b[31mINJECT\n# BAD", True, -1, 2.5, None, ["x"]])
def test_a_count_of_files_read_that_is_not_a_number_is_never_printed(read):
    # A graph read back is a file like any other (the review of 2026-11-29).

    document = {
        "nodes": [],
        "edges": [],
        "gaps": [],
        "unresolved": [],
        "notes": [],
        "files": {"read": read},
    }
    for text in (summary(document), markdown(document)):
        assert "INJECT" not in text and "\x1b" not in text and "0 files read" in text
    assert "3 files read" in summary(
        document | {"files": {"read": 3}}
    ) and "0 files read" in summary(document | {"files": "x"})
