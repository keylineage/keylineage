"""Item 29: an organisation's GitHub Actions secret is one entry, whichever repositories' workflows name it."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from conftest import edges, node_ids, write_tree

from keylineage import copies, verify
from keylineage.audit import audit, findings
from keylineage.clean import PlanError
from keylineage.clean import plan as clean_plan
from keylineage.github_probe import load
from keylineage.report import explain
from keylineage.scan import scan
from keylineage.ui import page

WHEN = "2026-10-01T00:00:00Z"
API, WORKER = "github.com/acme/api", "github.com/acme/worker"
SHARED = "gh-org-secret:github.com/acme:OPENAI_API_KEY"

WORKFLOW = """\
name: ci
on: [push]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: acme/deploy-action@v1
        with:
          token: ${{ secrets.deploy_token }}
      - run: python app.py
        env:
          OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}
"""
APP = """\
import os
from openai import OpenAI

client = OpenAI(api_key=os.environ["OPENAI_API_KEY"])
client.chat.completions.create()
"""
ORGANISATION = [
    {"name": "OPENAI_API_KEY", "updated_at": WHEN, "visibility": "all"},
    {"name": "DEPLOY_TOKEN", "updated_at": "2026-09-01T00:00:00Z", "visibility": "selected"},
    {"name": "UNNAMED", "updated_at": "2025-01-01T00:00:00Z", "visibility": "private"},
]


def listing(names: tuple | list = (), outcome: str = "listed", **more: object) -> dict:
    """One listing as the probe records it: names with the time each was written, or what was said instead."""
    return {
        "outcome": outcome,
        "said": "",
        "asked_at": "2026-11-30T10:00:00Z",
        "command": [],
        "exit_code": 0,
        "secrets": [
            {"name": name, "updated_at": WHEN} if isinstance(name, str) else name for name in names
        ],
        "names_not_plain": 0,
    } | more


def repository(
    name: str, names: tuple | list = (), environments: dict | None = None, **more: object
) -> dict:
    """A repository's listings: its own secrets, its environments, and each environment's secrets."""
    environments = environments or {}
    return (
        {"repository": name}
        | listing(names)
        | {
            "environments": {
                "outcome": "listed",
                "said": "",
                "asked_at": "",
                "command": [],
                "exit_code": 0,
                "names": sorted(environments),
                "names_not_plain": 0,
            },
            "environment_secrets": [
                {"environment": environment} | listing(held)
                for environment, held in sorted(environments.items())
            ],
        }
        | more
    )


def record(repositories: list[dict], organisations: dict[str, dict], file: str = "gh.json") -> dict:
    """A probe of GitHub Actions secrets, as `github_probe.load` gives one back."""
    return {
        "$keylineage": "probe",
        "schema": "1.0",
        "kind": "github-actions-secrets",
        "host": "github.com",
        "as": "octo-operator",
        "file": file,
        "finished_at": "2026-11-30T10:00:09Z",
        "complete": True,
        "repositories": repositories,
        "organisations": [{"owner": owner} | found for owner, found in organisations.items()],
        "problems": [],
    }


def work(tmp_path: Path, files: dict[str, str] | None = None, names=(API, WORKER)) -> str:
    """A work folder of repositories under HOST/OWNER/NAME, each with the workflow and the code it runs."""
    found = {
        f"{name}/{rel}": text
        for name in names
        for rel, text in {".github/workflows/ci.yml": WORKFLOW, "app.py": APP}.items()
    }
    root = write_tree(tmp_path / "work", found | (files or {}))
    for name in names:
        (tmp_path / "work" / name / ".git").mkdir(exist_ok=True)
    return root


def both(tmp_path: Path, organisation: list | None = None, **more: object) -> dict:
    return scan(
        work(tmp_path),
        probes=[
            record(
                [repository("acme/api"), repository("acme/worker")],
                {"acme": listing(ORGANISATION if organisation is None else organisation)},
            )
        ],
        **more,
    )


def kinds(document: dict, prefix: str = "gh-") -> set[tuple[str, str]]:
    return {(g["kind"], g["node"]) for g in document["gaps"] if g["node"].startswith(prefix)}


def into(document: dict, node: str, kind: str) -> list[str]:
    return sorted(e["src"] for e in edges(document, kind, node))


def test_a_secret_of_the_organisation_that_two_repositories_name_is_one_entry_with_both(tmp_path):
    document = both(tmp_path)

    # One node for each of the organisation's secrets, and none of a repository's own under those names.
    assert node_ids(document, "github-actions-secret") == [
        "gh-org-secret:github.com/acme:DEPLOY_TOKEN",
        SHARED,
        "gh-org-secret:github.com/acme:UNNAMED",
    ]
    workflows = [f"file:{name}/.github/workflows/ci.yml" for name in (API, WORKER)]
    assert into(document, SHARED, "reads") == workflows
    assert into(document, SHARED, "sets") == workflows
    # What the workflow sets reaches the code that reads the name, in each repository.
    assert into(document, SHARED, "bound-to") == [
        f"env:{API}:OPENAI_API_KEY",
        f"env:{WORKER}:OPENAI_API_KEY",
    ]
    # And the action a step hands the other one to is said of the organisation's.
    (handed,) = [e for e in edges(document, "sent-to") if e["dst"] == "action:acme/deploy-action"]
    assert handed["src"] == "gh-org-secret:github.com/acme:DEPLOY_TOKEN"
    assert len(handed["evidence"]) == 2

    text = audit(document)
    assert (
        f"  {SHARED}   2 repositories ({API}, {WORKER}), 4 places   last written {WHEN}\n" in text
    )
    assert text.startswith(
        "keylineage audit: 2 repositories; 2 store entries in use, 0 dead candidates, 0 broken references, 1 not known\n"
    )


def test_the_organisations_secret_is_held_in_the_organisations_store_with_what_its_listing_said(
    tmp_path,
):
    document = both(tmp_path)
    by_id = {node["id"]: node for node in document["nodes"]}

    assert by_id[SHARED]["attrs"] == {
        "host": "github.com",
        "organisation": "acme",
        "name": "OPENAI_API_KEY",
        "level": "organisation",
        "visibility": "all",
    }
    assert by_id["gh-org-store:github.com/acme"] == {
        "id": "gh-org-store:github.com/acme",
        "kind": "github-store",
        "attrs": {
            "organisation": "acme",
            "outcome": "listed",
            "host": "github.com",
            "asked_at": "2026-11-30T10:00:00Z",
        },
    }
    (held,) = edges(document, "in-store", "gh-org-store:github.com/acme")[1:2]
    assert (held["src"], held["attrs"]) == (
        SHARED,
        {"level": "organisation acme", "updated_at": WHEN},
    )
    assert [(e["file"], e["line"], e["text"]) for e in held["evidence"]] == [
        ("gh.json", 1, "listed at organisation acme")
    ]
    # A repository's own store holds nothing of the organisation's.
    assert edges(document, "in-store", f"gh-store:{API}") == []


def test_one_no_workflow_names_is_listed_as_not_known_and_never_as_a_dead_candidate(tmp_path):
    document = both(tmp_path)

    assert kinds(document) == {("organisation-not-named", "gh-org-secret:github.com/acme:UNNAMED")}
    (gap,) = document["gaps"]
    assert gap == {
        "kind": "organisation-not-named",
        "node": "gh-org-secret:github.com/acme:UNNAMED",
        "detail": "stored for the organisation acme; no workflow read is given it",
        "visibility": "private",
        "written": "2025-01-01T00:00:00Z",
    }
    text = audit(document)
    assert (
        "\nNot known (1)\n"
        "  Stored for an organisation, and named by no workflow read: repositories that were not read may use it (1)\n"
        "    gh-org-secret:github.com/acme:UNNAMED   last written 2025-01-01T00:00:00Z   given to its private repositories   gh.json:1\n"
    ) in text
    assert "Dead candidates" not in text
    # It is no candidate for removal either: GitHub keeps no deleted secret, and this one is not dead.
    with pytest.raises(PlanError):
        clean_plan(document, ["gh-org-secret:github.com/acme:UNNAMED"])


@pytest.mark.parametrize(
    ("visibility", "said"),
    [
        ("all", ""),
        (
            "private",
            "   given to the organisation's private repositories: whether each of these is one was not asked",
        ),
        ("selected", "   given to selected repositories: which ones was not asked"),
        ("internal", "   which of the organisation's repositories are given it is not known"),
        (None, "   which of the organisation's repositories are given it is not known"),
    ],
)
def test_the_join_says_where_it_cannot_tell_that_a_repository_is_given_the_secret(
    tmp_path, visibility, said
):
    stored = {"name": "OPENAI_API_KEY", "updated_at": WHEN} | (
        {"visibility": visibility} if visibility else {}
    )
    document = both(tmp_path, [stored])

    # Joined all the same: a consumer that may be one is not left out of who uses the key.
    (line,) = [item["line"] for item in findings(document)["in_use"] if item["node"] == SHARED]
    assert line == (
        f"  {SHARED}   2 repositories ({API}, {WORKER}), 4 places{said}   last written {WHEN}"
    )
    recorded = {node["id"]: node for node in document["nodes"]}[SHARED]["attrs"].get("visibility")
    assert recorded == (visibility if visibility in ("all", "private", "selected") else None)


def test_a_name_the_repository_stores_itself_stays_the_repositorys_own(tmp_path):
    document = scan(
        work(tmp_path),
        probes=[
            record(
                [repository("acme/api", ["OPENAI_API_KEY"]), repository("acme/worker")],
                {"acme": listing(ORGANISATION)},
            )
        ],
    )

    own = f"gh-secret:{API}:OPENAI_API_KEY"
    assert into(document, own, "reads") == [f"file:{API}/.github/workflows/ci.yml"]
    assert into(document, SHARED, "reads") == [f"file:{WORKER}/.github/workflows/ci.yml"]
    # The repository's node still says the organisation holds the name too: a level of its own store.
    assert sorted(e["attrs"]["level"] for e in edges(document, "in-store", f"gh-store:{API}")) == [
        "organisation acme",
        "repository",
    ]
    text = audit(document)
    assert f"  {SHARED}   1 repository ({WORKER}), 2 places   last written {WHEN}\n" in text
    assert f"  {own}   1 repository ({API}), 2 places   last written {WHEN}\n" in text


def test_a_name_an_environment_of_the_repository_stores_stays_the_repositorys_own(tmp_path):
    document = scan(
        work(tmp_path, names=(API,)),
        probes=[
            record(
                [repository("acme/api", environments={"production": ["OPENAI_API_KEY"]})],
                {"acme": listing(ORGANISATION)},
            )
        ],
    )

    assert into(document, SHARED, "reads") == []
    assert into(document, f"gh-secret:{API}:OPENAI_API_KEY", "reads") == [
        f"file:{API}/.github/workflows/ci.yml"
    ]
    # The other name is in no environment: it is the organisation's.
    assert into(document, "gh-org-secret:github.com/acme:DEPLOY_TOKEN", "reads") == [
        f"file:{API}/.github/workflows/ci.yml"
    ]
    # The organisation's is then named by no workflow for certain, and says which node may be given its own instead.
    (gap,) = [g for g in document["gaps"] if g["node"] == SHARED]
    assert gap["detail"] == (
        "stored for the organisation acme; no workflow read is given it; one of this name is also at "
        f"gh-secret:{API}:OPENAI_API_KEY, which may be given its own instead"
    )


NOT_MADE = {
    "the repository's secrets": {"outcome": "not-listed"},
    "its environments": {
        "environments": {
            "outcome": "not-listed",
            "said": "HTTP 403",
            "asked_at": "",
            "command": [],
            "exit_code": 1,
            "names": [],
        }
    },
    "an environment's secrets": {
        "environments": {
            "outcome": "listed",
            "said": "",
            "asked_at": "",
            "command": [],
            "exit_code": 0,
            "names": ["production"],
            "names_not_plain": 0,
        },
        "environment_secrets": [{"environment": "production"} | listing(outcome="not-asked")],
    },
    "an environment whose name is not plain": {
        "environments": {
            "outcome": "listed",
            "said": "",
            "asked_at": "",
            "command": [],
            "exit_code": 0,
            "names": [],
            "names_not_plain": 1,
        }
    },
    "a name set aside": {"names_not_plain": 1},
}


@pytest.mark.parametrize("what", sorted(NOT_MADE))
def test_nothing_is_combined_where_a_listing_of_the_repositorys_own_was_not_made(tmp_path, what):
    document = scan(
        work(tmp_path, names=(API,)),
        probes=[record([repository("acme/api") | NOT_MADE[what]], {"acme": listing(ORGANISATION)})],
    )

    # As before: the repository's own node, which says the organisation holds the name.
    own = f"gh-secret:{API}:OPENAI_API_KEY"
    assert into(document, own, "reads") == [f"file:{API}/.github/workflows/ci.yml"]
    assert into(document, SHARED, "reads") == []
    assert [e["attrs"]["level"] for e in edges(document, "in-store", f"gh-store:{API}")] == [
        "organisation acme",
        "organisation acme",
    ]
    assert ("organisation-not-named", SHARED) in kinds(document)
    assert not [g for g in document["gaps"] if g["node"] == own]


@pytest.mark.parametrize("held", [(), ORGANISATION])
def test_nothing_is_combined_where_the_organisations_listing_was_refused(tmp_path, held):
    # A refusal lists nothing; a record that holds names beside one all the same is not taken as a listing.
    document = scan(
        work(tmp_path),
        probes=[
            record(
                [repository("acme/api"), repository("acme/worker")],
                {"acme": listing(held, outcome="not-listed")},
            )
        ],
    )

    assert node_ids(document, "github-actions-secret") == [
        f"gh-secret:{API}:DEPLOY_TOKEN",
        f"gh-secret:{API}:OPENAI_API_KEY",
        f"gh-secret:{WORKER}:DEPLOY_TOKEN",
        f"gh-secret:{WORKER}:OPENAI_API_KEY",
    ]
    # No store of the organisation's either: its listing is not one.
    assert node_ids(document, "github-store") == [f"gh-store:{API}", f"gh-store:{WORKER}"]
    assert {kind for kind, _ in kinds(document)} == ({"not-visible"} if not held else set())


def test_a_secret_the_repository_stores_and_no_workflow_names_is_dead_by_its_own_level_alone(
    tmp_path,
):
    later = [{"name": "OLD_KEY", "updated_at": "2026-11-01T00:00:00Z", "visibility": "all"}]
    document = scan(
        work(tmp_path, names=(API,)),
        probes=[
            record(
                [
                    repository(
                        "acme/api", [{"name": "OLD_KEY", "updated_at": "2021-01-01T00:00:00Z"}]
                    )
                ],
                {"acme": listing(later)},
            )
        ],
    )

    # The repository's own is a dead candidate, by where and when the repository holds it; the organisation's is not.
    own = f"gh-secret:{API}:OLD_KEY"
    (dead,) = [g for g in document["gaps"] if g["node"] == own]
    assert dead == {
        "kind": "no-reference-read",
        "node": own,
        "detail": "stored at repository; no workflow read names it",
        "written": "2021-01-01T00:00:00Z",
    }
    assert sorted(e["attrs"]["level"] for e in edges(document, "in-store", f"gh-store:{API}")) == [
        "organisation acme",
        "repository",
    ]
    (unknown,) = [g for g in document["gaps"] if g["node"].endswith("/acme:OLD_KEY")]
    assert unknown["kind"] == "organisation-not-named" and unknown["detail"].endswith(
        f"one of this name is also at {own}, which may be given its own instead"
    )


def test_what_a_listing_did_not_say_of_a_secret_is_left_out_of_what_is_said_of_it(tmp_path):
    document = both(tmp_path, [{"name": "BARE", "updated_at": ""}])

    assert [g for g in document["gaps"] if g["node"].endswith(":BARE")] == [
        {
            "kind": "organisation-not-named",
            "node": "gh-org-secret:github.com/acme:BARE",
            "detail": "stored for the organisation acme; no workflow read is given it",
        }
    ]
    assert "\n    gh-org-secret:github.com/acme:BARE   gh.json:1\n" in audit(document)


def test_a_host_and_an_owner_are_one_whatever_case_a_record_writes_them_in(tmp_path):
    written = record([repository("Acme/api")], {"ACME": listing(ORGANISATION)}) | {
        "host": "GitHub.com"
    }
    document = scan(work(tmp_path, names=(API,)), probes=[written])

    assert into(document, SHARED, "reads") == [f"file:{API}/.github/workflows/ci.yml"]
    assert [e["dst"] for e in edges(document, "in-store") if e["src"] == SHARED] == [
        "gh-org-store:github.com/acme"
    ]
    assert kinds(document) == {("organisation-not-named", "gh-org-secret:github.com/acme:UNNAMED")}


def test_an_organisation_with_no_record_in_the_probe_is_no_store(tmp_path):
    document = scan(
        work(tmp_path, names=(API,)),
        probes=[record([repository("acme/api")], {"other": listing(ORGANISATION)})],
    )

    assert node_ids(document, "github-store") == [f"gh-store:{API}"]
    assert {kind for kind, _ in kinds(document)} == {"not-probed"}


def test_what_a_repository_neither_stores_nor_names_is_no_node_of_its_own(tmp_path):
    # Before, each repository had a node for every secret of its organisation, used or not.
    document = both(tmp_path)

    assert not [node for node in node_ids(document) if node.startswith("gh-secret:")]
    assert "gh-secret:" not in audit(document) + (explain(document, "UNNAMED") or "")


def test_a_secret_terraform_manages_for_the_repository_stays_the_repositorys(tmp_path):
    module = """\
resource "github_actions_secret" "openai" {
  repository      = "api"
  secret_name     = "OPENAI_API_KEY"
  plaintext_value = var.openai
}
"""
    document = scan(
        work(tmp_path, {f"{API}/infra/main.tf": module}, names=(API,)),
        probes=[record([repository("acme/api")], {"acme": listing(ORGANISATION)})],
    )

    # What the workflow says moves; what the module manages is the repository's own secret.
    own = f"gh-secret:{API}:OPENAI_API_KEY"
    assert into(document, SHARED, "reads") == [f"file:{API}/.github/workflows/ci.yml"]
    assert into(document, own, "manages") == [f"file:{API}/infra/main.tf"]
    assert into(document, own, "reads") == into(document, own, "sets") == []


def test_githubs_own_token_is_never_an_organisations_secret(tmp_path):
    workflow = WORKFLOW.replace("secrets.deploy_token", "secrets.GITHUB_TOKEN")
    document = scan(
        work(tmp_path, {f"{API}/.github/workflows/ci.yml": workflow}, names=(API,)),
        probes=[
            record(
                [repository("acme/api")],
                {"acme": listing([{"name": "GITHUB_TOKEN", "updated_at": WHEN}])},
            )
        ],
    )

    assert into(document, f"gh-secret:{API}:GITHUB_TOKEN", "reads") == [
        f"file:{API}/.github/workflows/ci.yml"
    ]
    assert into(document, "gh-org-secret:github.com/acme:GITHUB_TOKEN", "reads") == []


def test_a_name_is_compared_as_github_stores_it_whatever_case_a_record_holds(tmp_path):
    lower = [{"name": "openai_api_key", "updated_at": WHEN, "visibility": "all"}]
    document = scan(
        work(tmp_path),
        probes=[
            record(
                [repository("acme/api"), repository("acme/worker", ["openai_api_key"])],
                {"acme": listing(lower)},
            )
        ],
    )

    assert into(document, SHARED, "reads") == [f"file:{API}/.github/workflows/ci.yml"]
    assert into(document, f"gh-secret:{WORKER}:OPENAI_API_KEY", "reads") == [
        f"file:{WORKER}/.github/workflows/ci.yml"
    ]


def test_a_repository_stated_by_its_address_is_joined_to_its_organisation_too(tmp_path):
    root = write_tree(
        tmp_path / "work",
        {"checkout/.github/workflows/ci.yml": WORKFLOW, "checkout/app.py": APP},
    )
    (tmp_path / "work" / "checkout" / ".git").mkdir()
    probe = record([repository("acme/api")], {"acme": listing(ORGANISATION)})

    stated = scan(root, probes=[probe], addresses=[("checkout", "github.com/acme/api")])
    assert into(stated, SHARED, "reads") == ["file:checkout/.github/workflows/ci.yml"]
    assert into(scan(root, probes=[probe]), SHARED, "reads") == []


def test_a_variable_a_workflow_sets_from_it_and_nothing_uses_names_the_organisations_secret(
    tmp_path,
):
    workflow = WORKFLOW.replace("OPENAI_API_KEY: ${{", "UNUSED_HERE: ${{").replace(
        "python app.py", "echo done"
    )
    document = scan(
        work(tmp_path, {f"{API}/.github/workflows/ci.yml": workflow}, names=(API,)),
        probes=[record([repository("acme/api")], {"acme": listing(ORGANISATION)})],
    )

    (gap,) = [g for g in document["gaps"] if g["kind"] == "workflow-env-unused"]
    assert (gap["node"], gap["name"]) == (SHARED, "UNUSED_HERE")


def test_an_audit_of_one_repository_shows_the_organisations_secret_it_uses_and_no_other(tmp_path):
    text = audit(both(tmp_path), WORKER)

    assert f"  {SHARED}   1 repository ({WORKER}), 2 places   last written {WHEN}\n" in text
    assert "UNNAMED" not in text and "0 not known" in text


def test_an_organisations_secret_only_a_dead_candidate_references_is_not_known(tmp_path):
    # No graph the linker writes holds this today (a workflow's own reference is always a use), so one is written out.
    binding = {
        "src": f"file:{API}/deploy.yaml",
        "dst": SHARED,
        "kind": "mentions",
        "name": "OPENAI_API_KEY",
        "attrs": {},
        "evidence": [{"file": f"{API}/deploy.yaml", "line": 3, "reader": "written", "text": ""}],
    }
    document = {
        "schema": "1.4",
        "repositories": [API],
        "nodes": [
            {
                "id": SHARED,
                "kind": "github-actions-secret",
                "attrs": {"level": "organisation", "name": "OPENAI_API_KEY"},
            },
            {
                "id": f"gh-secret:{API}:OWN",
                "kind": "github-actions-secret",
                "attrs": {"repository": API, "name": "OWN"},
            },
        ],
        "edges": [binding, binding | {"dst": f"gh-secret:{API}:OWN", "name": "OWN"}],
        "gaps": [
            {
                "kind": "bound-not-named",
                "node": node,
                "name": name,
                "repository": API,
                "code": [API],
            }
            for node, name in ((SHARED, "OPENAI_API_KEY"), (f"gh-secret:{API}:OWN", "OWN"))
        ],
    }

    found = findings(document)
    dead, unknown = found["groups"]
    assert found["summary"].endswith(
        "0 store entries in use, 3 dead candidates, 0 broken references, 1 not known"
    )
    assert [(s["kind"], [i["node"] for i in s["items"]]) for s in dead["sections"]] == [
        ("bound-not-named", [SHARED, f"gh-secret:{API}:OWN"]),
        ("only-dead", [f"gh-secret:{API}:OWN"]),
    ]
    assert (unknown["title"], unknown["total"]) == ("Not known", 1)
    assert unknown["sections"] == [
        {
            "kind": "organisation-only-dead",
            "line": "  Stored for an organisation, and referenced only by a dead candidate above: repositories that were not read may use it (1)",
            "items": [{"node": SHARED, "line": f"    {SHARED}   through file:{API}/deploy.yaml"}],
        }
    ]


def test_a_statement_of_copies_takes_an_organisations_secret_and_verify_says_why_it_is_not_compared(
    tmp_path,
):
    stated = tmp_path / "copies.toml"
    stated.write_text(f'[copies]\nopenai = ["{SHARED}", "aws-sm:prod/openai"]\n')

    assert copies.kind_of(SHARED) == "github-actions-secret"
    assert [entry for _, entry, _ in copies.load(str(stated))["copies"]] == [
        SHARED,
        "aws-sm:prod/openai",
    ]
    assert (
        verify.how_to_read(SHARED, verify.Options()) == "GitHub never gives a secret's value back"
    )
    document = both(tmp_path, copies=copies.load(str(stated)))
    (credential,) = findings(document)["copies"]
    assert [(item["node"], item["state"]) for item in credential["items"]] == [
        ("aws-sm:prod/openai", "seen by no probe"),
        (SHARED, "in use"),
    ]
    with pytest.raises(ValueError, match=r"gh-secret:, gh-org-secret:\)"):
        bad = tmp_path / "bad.toml"
        bad.write_text('[copies]\nopenai = ["gh-team-secret:x", "aws-sm:prod/openai"]\n')
        copies.load(str(bad))


def test_a_record_written_out_and_read_back_joins_the_same(tmp_path):
    written = record(
        [repository("acme/api"), repository("acme/worker")], {"acme": listing(ORGANISATION)}
    )
    del written["file"]
    path = tmp_path / "gh.json"
    path.write_text(json.dumps(written))

    document = scan(work(tmp_path), probes=[load(str(path))])
    assert into(document, SHARED, "reads") == [
        f"file:{name}/.github/workflows/ci.yml" for name in (API, WORKER)
    ]


def test_the_page_names_the_organisations_store_and_its_secrets(tmp_path):
    html = page(both(tmp_path))

    assert '"gh-org-store:github.com/acme"' in html and f'"{SHARED}"' in html
    assert 'a.organisation ? "Organisation " + a.organisation + ": " : ""' in html


@pytest.mark.parametrize(
    ("what", "said"),
    [
        ("its environments", "not-listed"),
        ("an environment's secrets", "not-asked"),
        ("an environment whose name is not plain", "names-not-plain"),
        ("a name set aside", "listed"),  # the repository's own names: no environment's
    ],
)
def test_the_store_says_whether_every_environment_s_secrets_were_listed(tmp_path, what, said):
    document = scan(
        work(tmp_path, names=(API,)),
        probes=[record([repository("acme/api") | NOT_MADE[what]], {"acme": listing(ORGANISATION)})],
    )
    (store,) = [n for n in document["nodes"] if n["id"] == f"gh-store:{API}"]
    assert store["attrs"]["environments"] == said


def test_a_store_whose_environments_and_their_secrets_were_listed_says_so(tmp_path):
    held = {"production": ["OTHER"], "staging": []}
    document = scan(
        work(tmp_path, names=(API,)),
        probes=[record([repository("acme/api", environments=held)], {"acme": listing()})],
    )
    (store,) = [n for n in document["nodes"] if n["id"] == f"gh-store:{API}"]
    assert store["attrs"]["environments"] == "listed"
    env_listing = {"environment": "staging"} | listing(names_not_plain=2)
    document = scan(
        work(tmp_path, names=(API,)),
        probes=[
            record(
                [
                    repository("acme/api", environments=held)
                    | {"environment_secrets": [env_listing]}
                ],
                {"acme": listing()},
            )
        ],
    )
    (store,) = [n for n in document["nodes"] if n["id"] == f"gh-store:{API}"]
    assert store["attrs"]["environments"] == "names-not-plain"
