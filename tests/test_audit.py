"""What nothing uses: names bound and never read, entries stored and never referenced, and the audit that lists them."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

import pytest
from conftest import edges, write_tree

from keylineage import link as link_module
from keylineage import serving as serving_module
from keylineage import vault_probe
from keylineage.audit import BROKEN, DEAD, NOT_KNOWN, audit
from keylineage.cli import main
from keylineage.model import VAULT_MAX_DEPTH
from keylineage.scan import scan, to_json
from keylineage.vault_probe import load

MAIN = """
import os
from decouple import config


# A helper that keylineage does not know reads the environment.
LEGACY_TOKEN = config("LEGACY_TOKEN")


API_KEY = os.environ["API_KEY"]
"""
POD = """
apiVersion: v1
kind: Pod
metadata: {name: api}
spec:
  containers:
    - name: api
      env:
        - name: API_KEY
          valueFrom:
            secretKeyRef: {name: app, key: api}
        - name: LEGACY_TOKEN
          valueFrom:
            secretKeyRef: {name: app, key: legacy}
        - name: DEAD_KEY
          valueFrom:
            secretKeyRef: {name: app, key: dead}
        - name: dotted.name
          valueFrom:
            secretKeyRef: {name: app, key: dotted}
"""
STORE = """
apiVersion: external-secrets.io/v1beta1
kind: SecretStore
metadata: {name: vault}
spec:
  provider:
    vault: {server: "https://vault.example.com", path: secret, version: v2}
"""
EXTERNAL_SECRET = """
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata: {name: app}
spec:
  secretStoreRef: {name: vault, kind: SecretStore}
  data:
    - secretKey: api
      remoteRef: {key: orders/api, property: key}
    - secretKey: legacy
      remoteRef: {key: orders/legacy}
    - secretKey: dead
      remoteRef: {key: orders/dead}
    - secretKey: dotted
      remoteRef: {key: orders/dotted}
    - secretKey: unmounted
      remoteRef: {key: orders/unmounted}
    - secretKey: missing
      remoteRef: {key: orders/missing}
"""
STORED = (
    ("api", "2026-10-01T00:00:00Z"),
    ("dead", ""),
    ("dotted", ""),
    ("forgotten", "2021-03-04T05:06:07Z"),
    ("legacy", ""),
    ("unmounted", "2022-01-01T00:00:00Z"),
)
PROBE = {
    "$keylineage": "probe", "schema": "1.0", "kind": "vault-kv", "server": "prod", "as": "ldap-operator", "finished_at": "2026-11-27T12:00:09Z", "complete": True,
    "mounts": [
        {
            "mount": "secret", "version": "2",
            "folders": [{"path": "", "outcome": "listed", "asked_at": "2026-11-27T12:00:02Z"}, {"path": "orders/", "outcome": "listed"}, {"path": "locked/", "outcome": "not-listed"}],
            "secrets": [{"path": f"orders/{name}", "updated_at": when} for name, when in STORED],
        }
    ],
}  # fmt: skip
BILLING = "SOME_KEY: <path:secret/data/billing/some#key>\nOTHER_KEY: <path:secret/data/locked/other#key>\n"
SHARED = 'import os\nDEAD = os.environ["DEAD_KEY"]\nTOKEN = os.environ["API_KEY"]\n'


def repository(root: Path, name: str, files: dict[str, str]) -> None:
    write_tree(root / name, files)
    (root / name / ".git").mkdir()


@pytest.fixture
def estate(tmp_path: Path) -> Path:
    """Three repositories as one user has them: a service with its deployment, a chart with no code, a library."""
    root = tmp_path / "work"
    repository(
        root,
        "orders",
        {
            "app/main.py": MAIN,
            "deploy/pod.yaml": POD,
            "deploy/store.yaml": STORE,
            "deploy/es.yaml": EXTERNAL_SECRET,
        },
    )
    repository(root, "billing", {"values.yaml": BILLING})
    repository(root, "shared", {"lib.py": SHARED})
    (tmp_path / "vault.json").write_text(to_json(PROBE))
    return root


def bound_gaps(document: dict) -> list[tuple[str, str, str, str]]:
    return [
        (g["kind"], g["node"], g["name"], g["detail"])
        for g in document["gaps"]
        if g["kind"].startswith("bound-")
    ]


# --- A name bound and never read ---------------------------------------------------------------------

JOB = '{"env": {\n  "LEGACY_TOKEN": "{{secrets/ml-scope/legacy}}"\n}}\n'


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        # Nothing in the code holds the name: nothing here uses what is bound to it.
        (
            "import os\nX = os.environ['OTHER']\n",
            ("bound-not-named", "bound as LEGACY_TOKEN; no code read in this repository names it"),
        ),
        (
            "LEGACY_TOKENS = 1\nMY_LEGACY_TOKEN = 2\n",
            ("bound-not-named", "bound as LEGACY_TOKEN; no code read in this repository names it"),
        ),
        # The name is there, in no form read as a read: a class that is not known to read the environment, a helper, a comment. Not known.
        (
            "class Settings:\n    legacy_token: str\n",
            (
                "bound-not-read",
                "bound as LEGACY_TOKEN; code in this repository names it, in no form read as a read",
            ),
        ),
        (
            "x = config('LEGACY_TOKEN')\n",
            (
                "bound-not-read",
                "bound as LEGACY_TOKEN; code in this repository names it, in no form read as a read",
            ),
        ),
        (
            "# was LEGACY_TOKEN\n",
            (
                "bound-not-read",
                "bound as LEGACY_TOKEN; code in this repository names it, in no form read as a read",
            ),
        ),
        # A file the parser refuses still names what it names.
        (
            "def broken(:\n    Legacy_Token\n",
            (
                "bound-not-read",
                "bound as LEGACY_TOKEN; code in this repository names it, in no form read as a read",
            ),
        ),
        # Read: no gap at all.
        ("import os\nX = os.environ['LEGACY_TOKEN']\n", None),
        ("import os\nX = os.getenv('LEGACY_TOKEN')\n", None),
    ],
)
def test_a_bound_name_is_compared_with_the_python_of_its_repository(tmp_path, code, expected):
    document = scan(write_tree(tmp_path, {"app.py": code, "job.json": JOB}))

    found = bound_gaps(document)
    if expected is None:
        assert found == [] and [(e["src"], e["dst"]) for e in edges(document, "bound-to")] == [
            ("env:.:LEGACY_TOKEN", "databricks:ml-scope/legacy")
        ]
    else:
        assert found == [(expected[0], "databricks:ml-scope/legacy", "LEGACY_TOKEN", expected[1])]
        (gap,) = [g for g in document["gaps"] if g["kind"].startswith("bound-")]
        assert gap["repository"] == "."


def test_a_repository_with_no_python_is_not_compared_and_says_so(tmp_path):
    document = scan(write_tree(tmp_path, {"job.json": JOB}))

    assert document["gaps"] == []
    assert document["notes"] == [
        {
            "file": ".",
            "kind": "bindings-not-compared",
            "detail": "no Python, JavaScript, TypeScript, Rust, Go, Java, C, C++ or shell was read in this repository, so the names bound for it were not compared with code",
        }
    ]


def test_a_workloads_env_entries_are_bindings_too_each_to_its_own_secret_key(estate):
    document = scan(str(estate / "orders"))

    assert bound_gaps(document) == [
        (
            "bound-not-named",
            "k8s-secret:deploy:_/app#dead",
            "DEAD_KEY",
            "bound as DEAD_KEY; no code read in this repository names it",
        ),
        (
            "bound-not-read",
            "k8s-secret:deploy:_/app#legacy",
            "LEGACY_TOKEN",
            "bound as LEGACY_TOKEN; code in this repository names it, in no form read as a read",
        ),
        (
            "bound-not-read",
            "k8s-secret:deploy:_/app#dotted",
            "dotted.name",
            "bound as dotted.name; the name is not one that can be looked for in code",
        ),
    ]


def test_code_in_another_repository_does_not_excuse_a_binding(estate):
    document = scan(str(estate))

    # `shared` reads DEAD_KEY; `orders` binds it and never names it. Each repository is its own.
    assert (
        "bound-not-named",
        "k8s-secret:orders/deploy:_/app#dead",
        "DEAD_KEY",
        "bound as DEAD_KEY; no code read in this repository names it",
    ) in bound_gaps(document)
    assert {g["node"] for g in document["gaps"] if g["kind"] == "no-binding-read"} == {
        "env:shared:API_KEY",
        "env:shared:DEAD_KEY",
    }
    assert [n for n in document["notes"] if n["kind"] == "bindings-not-compared"] == [
        {
            "file": "billing",
            "kind": "bindings-not-compared",
            "detail": "no Python, JavaScript, TypeScript, Rust, Go, Java, C, C++ or shell was read in this repository, so the names bound for it were not compared with code",
        }
    ]


# --- Deployment files in one repository, the code in another: stated, never inferred -----------------------


@pytest.fixture
def gitops(tmp_path: Path) -> Path:
    root = tmp_path / "work"
    repository(
        root,
        "gitops",
        {
            "apps/orders/pod.yaml": POD,
            "apps/other/values.yaml": "OTHER_KEY: <path:secret/data/other#key>\n",
            "tools/check.py": "import sys\n",
        },
    )
    repository(root, "orders", {"app/main.py": MAIN})
    repository(root, "worker", {"job.py": 'import os\nK = os.environ["DEAD_KEY"]\n'})
    return root


def test_without_a_statement_nothing_joins_across_two_repositories(gitops):
    document = scan(str(gitops))

    assert edges(document, "bound-to") == []
    assert [g["node"] for g in document["gaps"] if g["kind"] == "no-binding-read"] == [
        "env:orders:API_KEY",
        "env:worker:DEAD_KEY",
    ]
    # Compared with the only Python its own repository has, every binding looks unused: the layout needs the statement.
    assert {g["kind"] for g in document["gaps"] if g["kind"].startswith("bound-")} == {
        "bound-not-named",
        "bound-not-read",
    }
    assert document["stated"] == {"avp_backend": "", "deploys": []}


def test_a_stated_directory_binds_names_for_the_code_of_the_repository_it_deploys(gitops):
    document = scan(str(gitops), deploys=[("gitops/apps/orders/", "orders")])

    assert [
        (e["src"], e["dst"], [v["file"] for v in e["evidence"]])
        for e in edges(document, "bound-to")
    ] == [
        (
            "env:orders:API_KEY",
            "k8s-secret:gitops/apps/orders:_/app#api",
            ["gitops/apps/orders/pod.yaml"],
        )
    ]
    assert bound_gaps(document) == [
        (
            "bound-not-named",
            "k8s-secret:gitops/apps/orders:_/app#dead",
            "DEAD_KEY",
            "bound as DEAD_KEY; no code read in orders names it",
        ),
        (
            "bound-not-read",
            "k8s-secret:gitops/apps/orders:_/app#legacy",
            "LEGACY_TOKEN",
            "bound as LEGACY_TOKEN; code in orders names it, in no form read as a read",
        ),
        # A directory nobody made a statement about is still its own repository's.
        (
            "bound-not-named",
            "avp:secret/data/other#key",
            "OTHER_KEY",
            "bound as OTHER_KEY; no code read in this repository names it",
        ),
        (
            "bound-not-read",
            "k8s-secret:gitops/apps/orders:_/app#dotted",
            "dotted.name",
            "bound as dotted.name; the name is not one that can be looked for in code",
        ),
    ]
    # The gap is about the repository the binding is written in.
    assert {g["repository"] for g in document["gaps"] if g["kind"].startswith("bound-")} == {
        "gitops"
    }
    assert document["stated"] == {
        "avp_backend": "",
        "deploys": [{"directory": "gitops/apps/orders", "code": "orders"}],
    }
    assert [g["detail"] for g in document["gaps"] if g["node"] == "env:worker:DEAD_KEY"] == [
        "code reads it; nothing read in this repository binds that name"
    ]


def test_a_statement_covers_its_directory_and_not_one_whose_name_starts_the_same(gitops):
    write_tree(
        gitops / "gitops", {"apps/orders-eu/pod.yaml": POD.replace("name: api", "name: api-eu")}
    )
    document = scan(str(gitops), deploys=[("gitops/apps/orders", "orders")])

    assert [(e["src"], e["dst"]) for e in edges(document, "bound-to")] == [
        ("env:orders:API_KEY", "k8s-secret:gitops/apps/orders:_/app#api")
    ]
    with pytest.raises(ValueError, match="nothing was read under 'gitops/apps/ord'"):
        scan(str(gitops), deploys=[("gitops/apps/ord", "orders")])


def test_a_directory_may_deploy_the_code_of_two_repositories(gitops):
    document = scan(
        str(gitops), deploys=[("gitops/apps/orders", "orders"), ("gitops/apps/orders", "worker")]
    )

    assert sorted((e["src"], e["dst"]) for e in edges(document, "bound-to")) == [
        ("env:orders:API_KEY", "k8s-secret:gitops/apps/orders:_/app#api"),
        ("env:worker:DEAD_KEY", "k8s-secret:gitops/apps/orders:_/app#dead"),
    ]
    # Read by one of the two: not a gap. Named by neither, or only named: said of both.
    assert [found for found in bound_gaps(document) if "apps/orders" in found[1]] == [
        (
            "bound-not-read",
            "k8s-secret:gitops/apps/orders:_/app#legacy",
            "LEGACY_TOKEN",
            "bound as LEGACY_TOKEN; code in orders, worker names it, in no form read as a read",
        ),
        (
            "bound-not-read",
            "k8s-secret:gitops/apps/orders:_/app#dotted",
            "dotted.name",
            "bound as dotted.name; the name is not one that can be looked for in code",
        ),
    ]


def test_a_stated_directory_whose_code_has_no_python_is_not_compared(gitops):
    repository(gitops, "empty", {"README.yaml": "a: 1\n"})
    document = scan(str(gitops), deploys=[("gitops/apps/other", "empty")])

    assert {
        "file": "gitops",
        "kind": "bindings-not-compared",
        "detail": "no Python, JavaScript, TypeScript, Rust, Go, Java, C, C++ or shell was read in empty, so the names bound for it were not compared with code",
    } in document["notes"]
    assert not any(g["node"] == "avp:secret/data/other#key" for g in document["gaps"])


def test_two_places_that_bind_one_name_for_a_repository_keep_each_link_and_mark_both(gitops):
    write_tree(
        gitops / "orders", {"deploy/values.yaml": "API_KEY: <path:secret/data/orders/api#key>\n"}
    )
    document = scan(str(gitops), deploys=[("gitops/apps/orders", "orders")])

    assert [(e["src"], e["dst"], e["attrs"]) for e in edges(document, "bound-to")] == [
        (
            "env:orders:API_KEY",
            "avp:secret/data/orders/api#key",
            {"binding": "one-of-several", "where": "orders/deploy/values.yaml"},
        ),
        (
            "env:orders:API_KEY",
            "k8s-secret:gitops/apps/orders:_/app#api",
            {
                "binding": "one-of-several",
                "stated": "deploys",
                "where": "workload:gitops/apps/orders:Pod/_/api",
            },
        ),
    ]
    assert [(u["reason"], u["candidates"]) for u in document["unresolved"]] == [
        (
            "the name is bound to more than one place for this repository",
            ["avp:secret/data/orders/api#key", "k8s-secret:gitops/apps/orders:_/app#api"],
        )
    ]
    assert [
        (g["kind"], g["node"], g["targets"])
        for g in document["gaps"]
        if g["kind"] == "multiple-bindings"
    ] == [
        (
            "multiple-bindings",
            "env:orders:API_KEY",
            ["avp:secret/data/orders/api#key", "k8s-secret:gitops/apps/orders:_/app#api"],
        )
    ]
    unbound = scan(str(gitops), deploys=[("gitops/apps/other", "worker")])["gaps"]
    assert [g["detail"] for g in unbound if g["node"] == "env:worker:DEAD_KEY"] == [
        "code reads it; nothing read for this repository binds that name"
    ]


@pytest.mark.parametrize(
    ("deploys", "message"),
    [
        ([("gitops/apps/nowhere", "orders")], "nothing was read under 'gitops/apps/nowhere'"),
        ([("", "orders")], "nothing was read under ''"),
        ([("/", "orders")], "nothing was read under ''"),
        ([("../work/gitops", "orders")], "nothing was read under '../work/gitops'"),
        ([("gitops/apps/../apps", "orders")], "nothing was read under 'gitops/apps/../apps'"),
        (
            [("gitops/apps/orders/pod.yaml", "orders")],
            "nothing was read under 'gitops/apps/orders/pod.yaml'",
        ),
        (
            [("gitops/apps", "missing")],
            "'missing' is not a repository in this tree; they are: gitops, orders, worker",
        ),
        ([("gitops/apps", "gitops/apps")], "'gitops/apps' is not a repository in this tree"),
    ],
)
def test_a_statement_about_a_place_that_is_not_there_is_refused(gitops, deploys, message, capfd):
    with pytest.raises(ValueError) as caught:
        scan(str(gitops), deploys=deploys)
    assert message in str(caught.value)

    assert main(["scan", str(gitops), "--deploys", f"{deploys[0][0]}={deploys[0][1]}"]) == 1
    assert "keylineage: " in capfd.readouterr().err


def test_a_tree_with_no_repository_has_only_dot_to_state(tmp_path):
    root = write_tree(tmp_path, {"a/x.yaml": "a: 1\n"})
    with pytest.raises(ValueError, match=r"they are: \."):
        scan(root, deploys=[("a", "a")])
    assert scan(root, deploys=[("a", ".")])["stated"]["deploys"] == [
        {"directory": "a", "code": "."}
    ]


# --- The audit ------------------------------------------------------------------------------------------

NOT_NAMED = "Bound to a name that the code it is bound for never names (1): code in a language that is not read, a name put together in a way that was not seen, or an image built elsewhere, may still read it"
NOT_READ = "Filled, and read by no workload in its unit (2): a workload defined outside the files read may still read it"
NOT_REFERENCED = "Stored, and referenced by nothing read (1): only the repositories read were looked at, and the store does not say here who reads from it"
ONLY_DEAD = "Referenced only by one of the above, so nothing read uses it in the end (2): the same limits as what references it"

WHOLE = f"""keylineage audit: 3 repositories; 5 store entries in use, 6 dead candidates, 1 broken reference, 4 not known
  probed: vault-kv prod as ldap-operator, 2026-11-27T12:00:09Z, complete
  not compared: billing: no Python, JavaScript, TypeScript, Rust, Go, Java, C, C++ or shell was read in this repository, so the names bound for it were not compared with code

Dead candidates (6)
  {NOT_NAMED}
    k8s-secret:orders/deploy:_/app#dead   as DEAD_KEY in orders   orders/deploy/pod.yaml:16
  {NOT_READ}
    k8s-secret:orders/deploy:_/app#missing   orders/deploy/es.yaml:18
    k8s-secret:orders/deploy:_/app#unmounted   orders/deploy/es.yaml:16
  {NOT_REFERENCED}
    vault:[secret]orders/forgotten   last written 2021-03-04T05:06:07Z   vault.json:1
  {ONLY_DEAD}
    vault:[secret]orders/dead   through k8s-secret:orders/deploy:_/app#dead
    vault:[secret]orders/unmounted   through k8s-secret:orders/deploy:_/app#unmounted   last written 2022-01-01T00:00:00Z

Broken references (1)
  Referenced, and the store has no such entry (1)
    vault:[secret]orders/missing   orders/deploy/es.yaml:18

Not known (4)
  Bound to a name that code holds, in no form read as a read (2)
    k8s-secret:orders/deploy:_/app#legacy   as LEGACY_TOKEN in orders   orders/deploy/pod.yaml:13
    k8s-secret:orders/deploy:_/app#dotted   as dotted.name in orders   orders/deploy/pod.yaml:19
  Read by code, and bound by nothing read (2)
    In use as a key (1): sent where a credential goes, bound to a store entry, or named as its key by a vendor's own package
      env:shared:API_KEY   shared/lib.py:3
    Spelled like a key (1): placed here by its spelling alone, and nothing read shows what it holds
      env:shared:DEAD_KEY   shared/lib.py:2

In use (5): something that was read references it
  avp:secret/data/billing/some#key   1 repository (billing), 1 place
  avp:secret/data/locked/other#key   1 repository (billing), 1 place
  vault:[secret]orders/api   1 repository (orders), 1 place   last written 2026-10-01T00:00:00Z
  vault:[secret]orders/dotted   1 repository (orders), 1 place
  vault:[secret]orders/legacy   1 repository (orders), 1 place
"""

ORDERS = f"""keylineage audit: repository orders; 3 store entries in use, 5 dead candidates, 1 broken reference, 2 not known
  probed: vault-kv prod as ldap-operator, 2026-11-27T12:00:09Z, complete

Dead candidates (5)
  {NOT_NAMED}
    k8s-secret:orders/deploy:_/app#dead   as DEAD_KEY   orders/deploy/pod.yaml:16
  {NOT_READ}
    k8s-secret:orders/deploy:_/app#missing   orders/deploy/es.yaml:18
    k8s-secret:orders/deploy:_/app#unmounted   orders/deploy/es.yaml:16
  {ONLY_DEAD}
    vault:[secret]orders/dead   through k8s-secret:orders/deploy:_/app#dead
    vault:[secret]orders/unmounted   through k8s-secret:orders/deploy:_/app#unmounted   last written 2022-01-01T00:00:00Z

Broken references (1)
  Referenced, and the store has no such entry (1)
    vault:[secret]orders/missing   orders/deploy/es.yaml:18

Not known (2)
  Bound to a name that code holds, in no form read as a read (2)
    k8s-secret:orders/deploy:_/app#legacy   as LEGACY_TOKEN   orders/deploy/pod.yaml:13
    k8s-secret:orders/deploy:_/app#dotted   as dotted.name   orders/deploy/pod.yaml:19

In use (3): something that was read references it
  vault:[secret]orders/api   1 repository (orders), 1 place   last written 2026-10-01T00:00:00Z
  vault:[secret]orders/dotted   1 repository (orders), 1 place
  vault:[secret]orders/legacy   1 repository (orders), 1 place
"""

BILLING_ONLY = """keylineage audit: repository billing; 2 store entries in use, 0 dead candidates, 0 broken references, 0 not known
  probed: vault-kv prod as ldap-operator, 2026-11-27T12:00:09Z, complete
  not compared: billing: no Python, JavaScript, TypeScript, Rust, Go, Java, C, C++ or shell was read in this repository, so the names bound for it were not compared with code

In use (2): something that was read references it
  avp:secret/data/billing/some#key   1 repository (billing), 1 place
  avp:secret/data/locked/other#key   1 repository (billing), 1 place
"""


def test_the_audit_says_what_nothing_uses_what_is_broken_what_is_not_known_and_what_is_in_use(
    estate, tmp_path, capfd
):
    probe = str(tmp_path / "vault.json")
    assert main(["audit", str(estate), "--probe", probe]) == 0
    assert capfd.readouterr().out == WHOLE

    assert main(["audit", str(estate), "--probe", probe, "--repository", "orders"]) == 0
    assert capfd.readouterr().out == ORDERS
    assert main(["audit", str(estate), "--probe", probe, "--repository", "billing"]) == 0
    assert capfd.readouterr().out == BILLING_ONLY


def test_the_sample_audit_is_the_recorded_text():
    """The sample tree with the record of a Vault probe beside it, as `keylineage audit --probe ... --avp-backend vault` prints it."""
    sample = Path(__file__).parent.parent / "examples" / "sample"
    actual = audit(
        scan(
            str(sample),
            probes=[load(str(sample.parent / "sample.vault-probe.json"))],
            avp_backend="vault",
        )
    )
    golden = sample.parent / "sample.audit.txt"
    if os.environ.get("KEYLINEAGE_UPDATE_GOLDEN"):
        golden.write_text(actual, encoding="utf-8")

    assert actual == golden.read_text(encoding="utf-8")


def test_a_saved_graph_gives_the_same_audit_and_takes_no_probe_of_its_own(estate, tmp_path, capfd):
    probe, graph = str(tmp_path / "vault.json"), str(tmp_path / "graph.json")
    assert main(["scan", str(estate), "--probe", probe, "--json", graph]) == 0
    capfd.readouterr()

    assert main(["audit", graph]) == 0
    assert capfd.readouterr().out == WHOLE
    for extra in (
        ["--probe", probe],
        ["--avp-backend", "vault"],
        ["--deploys", "orders/deploy=orders"],
    ):
        assert main(["audit", graph, *extra]) == 1
        assert "this graph was already made" in capfd.readouterr().err


def test_without_a_probe_the_audit_says_which_stores_it_could_not_look_inside(estate, capfd):
    assert (
        main(
            [
                "audit",
                str(estate),
                "--exclude",
                "billing/**",
                "--avp-backend",
                "vault",
                "--deploys",
                "orders/deploy=shared",
            ]
        )
        == 0
    )
    printed = capfd.readouterr().out

    assert printed.startswith(
        "keylineage audit: 2 repositories; 3 store entries in use, 6 dead candidates, 0 broken references, 2 not known\n"
        "  stated: argocd-vault-plugin placeholders read from vault\n"
        "  stated: orders/deploy deploys the code of shared\n"
        "  not probed: vault. What is stored there and referenced by nothing cannot be seen from files.\n"
    )
    # Bound for `shared` now. It reads DEAD_KEY, so that binding is in use; it never names LEGACY_TOKEN, so that one is not.
    # In use by `orders`, whose file binds it, and by `shared`, whose code its stated deployment is for (contracts).
    assert (
        "as DEAD_KEY" not in printed
        and "  vault:[secret]orders/dead   2 repositories (orders, shared), 1 place\n" in printed
    )
    assert (
        "    k8s-secret:orders/deploy:_/app#legacy   as LEGACY_TOKEN in orders   orders/deploy/pod.yaml:13\n"
        in printed
    )
    assert (
        "    vault:[secret]orders/legacy   through k8s-secret:orders/deploy:_/app#legacy\n"
        in printed
    )
    # The code `orders` has is no longer what these names are bound for.
    assert "    env:orders:API_KEY   orders/app/main.py:9\n" in printed


@pytest.mark.parametrize("stated", ["orders/deploy", "=orders", "orders/deploy="])
def test_a_statement_that_is_not_a_pair_is_refused(estate, stated, capfd):
    assert main(["audit", str(estate), "--deploys", stated]) == 1
    assert "--deploys takes DIR=REPOSITORY" in capfd.readouterr().err


def test_an_entry_with_one_reference_in_use_is_in_use_whatever_else_is_dead(tmp_path):
    pod = (
        POD
        + "        - name: ALSO_DEAD\n          valueFrom:\n            secretKeyRef: {name: app, key: api}\n"
    )
    document = scan(
        write_tree(
            tmp_path,
            {
                "app/main.py": MAIN,
                "deploy/pod.yaml": pod,
                "deploy/store.yaml": STORE,
                "deploy/es.yaml": EXTERNAL_SECRET,
            },
        )
    )
    text = audit(document)

    # The key `api` is read as API_KEY, which code reads, and as ALSO_DEAD, which nothing names: the key is in use.
    assert "    k8s-secret:deploy:_/app#api   as ALSO_DEAD   deploy/pod.yaml:22\n" in text
    assert "  vault:[secret]orders/api#key   1 repository (.), 1 place\n" in text
    assert "vault:[secret]orders/api#key   through" not in text


def test_a_workload_that_takes_the_whole_secret_reads_every_key_of_it(tmp_path):
    pod = POD.replace(
        "      env:\n", "      envFrom:\n        - secretRef: {name: app}\n      env:\n"
    )
    text = audit(
        scan(
            write_tree(
                tmp_path,
                {
                    "app/main.py": MAIN,
                    "deploy/pod.yaml": pod,
                    "deploy/store.yaml": STORE,
                    "deploy/es.yaml": EXTERNAL_SECRET,
                },
            )
        )
    )

    # DEAD_KEY is still a name nothing holds, and its binding is still listed; the Vault entry behind it is not called dead.
    assert (
        "as DEAD_KEY" in text
        and "through" not in text
        and "Filled, and read by no workload" not in text
    )
    assert "  vault:[secret]orders/dead   1 repository (.), 1 place\n" in text


def test_an_unreferenced_databricks_key_says_when_it_was_last_written(tmp_path):
    keys = [
        {"key": "old", "last_updated_ms": 1700000000000},
        {"key": "odd", "last_updated_ms": -5},
        {"key": "flag", "last_updated_ms": True},
        {"key": "far", "last_updated_ms": 99999999999999999},
    ]
    probe = {
        "kind": "databricks-secret-scopes",
        "workspace": "ws",
        "file": "dbx.json",
        "complete": True,
        "scopes": [{"scope": "ml", "outcome": "readable", "keys": keys}],
    }
    document = scan(write_tree(tmp_path, {"a.yaml": "a: 1\n"}), probes=[probe])

    assert [(g["node"], g.get("written")) for g in document["gaps"]] == [
        ("databricks:[ws]ml/far", None), ("databricks:[ws]ml/flag", None), ("databricks:[ws]ml/odd", None), ("databricks:[ws]ml/old", "2023-11-14T22:13:20Z"),
    ]  # fmt: skip
    text = audit(document)
    assert "    databricks:[ws]ml/old   last written 2023-11-14T22:13:20Z   dbx.json:1\n" in text
    assert (
        "  probed: databricks-secret-scopes ws, , complete\n" in text and "not probed" not in text
    )


def test_a_probe_that_did_not_finish_is_said_so(tmp_path):
    probe = {
        "kind": "vault-kv",
        "server": "prod",
        "as": "me",
        "finished_at": "t",
        "complete": False,
        "mounts": [],
    }
    assert "  probed: vault-kv prod as me, t, NOT complete\n" in audit(
        scan(write_tree(tmp_path, {"a.yaml": "a: 1\n"}), probes=[probe])
    )


def test_many_places_are_cut_short_with_a_count(tmp_path):
    files = {
        f"deploy/job{n}.json": '{"env": {\n  "MANY": "{{secrets/ml/many}}"\n}}\n' for n in range(8)
    }
    text = audit(scan(write_tree(tmp_path, {"app.py": "x = 1\n", **files})))

    assert (
        "    databricks:ml/many   as MANY   deploy/job0.json:2, deploy/job1.json:2, deploy/job2.json:2, deploy/job3.json:2, deploy/job4.json:2, +3 more\n"
        in text
    )


@pytest.mark.parametrize(
    "document",
    [
        {},
        {"nodes": [], "edges": [], "gaps": [], "repositories": []},
        {"gaps": [{}], "nodes": [{"id": "x"}], "probes": [{}], "notes": [{}], "stated": None},
    ],
)
def test_a_graph_with_little_in_it_still_reads(document):
    assert audit(document).startswith(
        "keylineage audit: 1 repository; 0 store entries in use, 0 dead candidates, 0 broken references, 0 not known\n"
    )
    # A repository the graph does not have is a mistake to say so about, not an audit with nothing in it.
    with pytest.raises(ValueError, match="'nowhere' is not a repository of this graph; they are: "):
        audit(document, "nowhere")


def test_a_gap_about_something_written_nowhere_is_still_listed():
    text = audit(
        {"gaps": [{"kind": "not-visible", "node": "vault:[secret]x"}], "repositories": ["a", "b"]}
    )

    assert (
        text
        == "keylineage audit: 2 repositories; 0 store entries in use, 0 dead candidates, 0 broken references, 1 not known\n\nNot known (1)\n  Referenced, and not visible to this login (1)\n    vault:[secret]x\n"
    )


def test_every_kind_of_gap_the_linker_makes_has_its_place_in_the_audit():
    source = Path(link_module.__file__).read_text(encoding="utf-8")
    source += Path(serving_module.__file__).read_text(encoding="utf-8")  # the `--serves` join's
    made = set(re.findall(r'"kind":\s*"([a-z-]+)"', source)) | set(
        re.findall(r'kind, said =\s*\(?\s*"([a-z-]+)"', source)
    )
    made |= set(
        re.findall(r'missing\.append\(\s*\(\s*"([a-z-]+)"', source)
    )  # the gap each Databricks workspace gives
    made |= set(
        link_module.SEVERAL[kind][1] for kind in link_module.SEVERAL
    )  # held by some probes only

    assert made == {group[0] for group in (*DEAD, *BROKEN, *NOT_KNOWN)} and len(made) == 34


def test_the_audit_never_holds_what_the_graph_does_not(estate, tmp_path):
    document = scan(
        str(estate),
        probes=[json.loads((tmp_path / "vault.json").read_text()) | {"file": "vault.json"}],
    )
    ids = {n["id"] for n in document["nodes"]}

    checked = 0
    for line in audit(document).splitlines():
        if "   " in line.strip():
            checked += 1
            assert line.strip().split("   ")[0] in ids, line
    assert checked == 16


# --- What a second reading found: a binding is dead for the code it is for, and for no other -----------------

ONE_POD = """
apiVersion: v1
kind: Pod
metadata: {{name: {name}}}
spec:
  containers:
    - name: app
      env:
        - name: {env}
          valueFrom:
            secretKeyRef: {{name: app, key: {key}}}
"""
ONE_SECRET = """
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata: {name: app}
spec:
  secretStoreRef: {name: vault, kind: SecretStore}
  data:
    - secretKey: token
      remoteRef: {key: shared/token}
"""


def test_one_chart_deployed_for_two_repositories_is_dead_only_for_the_one_that_does_not_read_it(
    tmp_path,
):
    work = tmp_path / "work"
    repository(
        work,
        "gitops",
        {
            "chart/Chart.yaml": "name: both\n",
            "chart/templates/store.yaml": STORE,
            "chart/templates/es.yaml": ONE_SECRET,
            "chart/templates/orders/pod.yaml": ONE_POD.format(
                name="orders", env="API_TOKEN", key="token"
            ),
            "chart/templates/billing/pod.yaml": ONE_POD.format(
                name="billing", env="API_TOKEN", key="token"
            ),
        },
    )
    repository(work, "orders", {"app.py": "x = 1\n"})
    repository(work, "billing", {"app.py": "import os\nT = os.environ['API_TOKEN']\n"})
    document = scan(
        str(work),
        deploys=[
            ("gitops/chart/templates/orders", "orders"),
            ("gitops/chart/templates/billing", "billing"),
        ],
    )

    assert [
        (g["kind"], g["repository"], g["code"])
        for g in document["gaps"]
        if g["kind"].startswith("bound-")
    ] == [("bound-not-named", "gitops", ["orders"])]
    text = audit(document)
    assert text.startswith(
        "keylineage audit: 3 repositories; 1 store entry in use, 1 dead candidate, 0 broken references, 0 not known\n"
    )
    # The line for what is dead names the place that binds it for orders, and not the one that binds it for billing.
    assert (
        "    k8s-secret:gitops/chart:_/app#token   as API_TOKEN in gitops   gitops/chart/templates/orders/pod.yaml:10\n"
        in text
    )
    assert "Referenced only by one of the above" not in text
    assert "  vault:[secret]shared/token   1 repository (gitops), 1 place\n" in text
    # The join the statement made says that it was stated.
    assert [(e["src"], e["attrs"]) for e in edges(document, "bound-to")] == [
        ("env:billing:API_TOKEN", {"stated": "deploys"})
    ]


def test_of_two_stated_directories_one_inside_the_other_the_inner_one_decides(tmp_path):
    work = tmp_path / "work"
    repository(
        work,
        "gitops",
        {
            "apps/a/job.json": '{"env": {\n  "TOKEN": "{{secrets/s/a}}"\n}}\n',
            "apps/special/job.json": '{"env": {\n  "TOKEN": "{{secrets/s/b}}"\n}}\n',
        },
    )
    repository(work, "main", {"app.py": "import os\nT = os.environ['TOKEN']\n"})
    repository(work, "special", {"app.py": "import os\nT = os.environ['TOKEN']\n"})
    document = scan(
        str(work), deploys=[("gitops/apps", "main"), ("gitops/apps/special", "special")]
    )
    assert sorted((e["src"], e["dst"]) for e in edges(document, "bound-to")) == [
        ("env:main:TOKEN", "databricks:s/a"),
        ("env:special:TOKEN", "databricks:s/b"),
    ]
    assert link_module.serves(
        "gitops/apps/special/x",
        [
            ("gitops/apps", "main"),
            ("gitops/apps/special", "special"),
            ("gitops/apps/special", "other"),
        ],
    ) == ("other", "special")
    assert link_module.serves("gitops/apps-old/x", [("gitops/apps", "main")]) == ()


def test_a_join_made_inside_one_repository_is_not_marked_as_stated(tmp_path):
    document = scan(
        write_tree(
            tmp_path,
            {
                "job.json": '{"env": {\n  "TOKEN": "{{secrets/s/k}}"\n}}\n',
                "app.py": "import os\nT = os.environ['TOKEN']\n",
            },
        )
    )
    assert [e["attrs"] for e in edges(document, "bound-to")] == [{}]


def test_an_entry_another_repository_uses_is_not_dead_in_the_audit_of_one_that_does_not(tmp_path):
    work = tmp_path / "work"
    repository(
        work,
        "r",
        {"job.json": '{"env": {\n  "OLD_TOKEN": "{{secrets/s/k}}"\n}}\n', "app.py": "x = 1\n"},
    )
    repository(
        work,
        "s",
        {
            "job.json": '{"env": {\n  "TOKEN": "{{secrets/s/k}}"\n}}\n',
            "app.py": "import os\nT = os.environ['TOKEN']\n",
        },
    )
    document = scan(str(work))
    only_r = audit(document, "r")
    assert only_r.startswith(
        "keylineage audit: repository r; 0 store entries in use, 1 dead candidate, 0 broken references, 0 not known\n"
    )
    assert (
        "    databricks:s/k   as OLD_TOKEN   r/job.json:2\n" in only_r
        and "Referenced only by one of the above" not in only_r
    )
    # Where nothing anywhere uses it, the audit of the one repository still says so.
    (work / "s" / "app.py").write_text("x = 1\n")
    assert "  Referenced only by one of the above, so nothing read uses it in the end (1)" in audit(
        scan(str(work)), "r"
    )


def test_the_audit_of_one_repository_keeps_what_is_broken_and_what_is_not_known_about_its_references(
    estate, tmp_path
):
    document = scan(str(estate), probes=[load(str(tmp_path / "vault.json"))], avp_backend="vault")
    whole, billing = audit(document), audit(document, "billing")
    assert (
        "  Referenced, and not visible to this login (1)\n    avp:secret/data/locked/other#key   billing/values.yaml:2\n"
        in whole
    )
    assert (
        "  Referenced, and not visible to this login (1)\n    avp:secret/data/locked/other#key   billing/values.yaml:2\n"
        in billing
    )
    # What it references and cannot see is still referenced; what the store does not have is not an entry.
    assert billing.startswith(
        "keylineage audit: repository billing; 1 store entry in use, 0 dead candidates, 1 broken reference, 1 not known\n"
    )
    assert (
        "  Referenced, and the store has no such entry (1)\n    avp:secret/data/billing/some#key   billing/values.yaml:1\n"
        in billing
    )
    # What is stored and referenced by nothing belongs to no repository, and is in the whole audit only.
    assert (
        "vault:[secret]orders/forgotten" in whole
        and "forgotten" not in billing
        and "forgotten" not in audit(document, "orders")
    )


def test_a_repository_the_graph_does_not_have_is_an_error_from_the_command_too(tmp_path, capsys):
    root = write_tree(tmp_path, {"job.json": '{"env": {\n  "TOKEN": "{{secrets/s/k}}"\n}}\n'})
    assert main(["audit", root, "--repository", "ordrs"]) == 1
    assert (
        capsys.readouterr().err
        == "keylineage: 'ordrs' is not a repository of this graph; they are: .\n"
    )
    assert main(["audit", root, "--repository", "."]) == 0


def test_the_unknown_repository_error_shows_the_graphs_repository_names_without_control_characters():
    document = {"repositories": ["svc-a\x1b[2J\r", "svc-b"]}
    with pytest.raises(ValueError) as error:
        audit(document, "nope")
    assert "\x1b" not in str(error.value) and "\r" not in str(error.value)
    assert "svc-b" in str(error.value)


WHOLE_SECRET = """
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata: {name: app}
spec:
  secretStoreRef: {name: vault, kind: SecretStore}
  dataFrom:
    - extract: {key: orders/all}
"""


@pytest.mark.parametrize(
    ("code", "state"),
    [
        ("x = 1\n", "dead"),
        ("import os\nK = os.environ['DEAD_KEY']\n", "used"),
        ("# DEAD_KEY is read by a settings class\n", "used"),
    ],
)
def test_a_secret_filled_whole_is_unused_when_every_reader_of_any_key_of_it_is(
    tmp_path, code, state
):
    files = {
        "deploy/store.yaml": STORE,
        "deploy/es.yaml": WHOLE_SECRET,
        "deploy/pod.yaml": ONE_POD.format(name="a", env="DEAD_KEY", key="dead"),
        "app.py": code,
    }
    text = audit(scan(write_tree(tmp_path, files)))
    if state == "dead":
        assert "0 store entries in use, 2 dead candidates" in text
        assert "    vault:[secret]orders/all   through k8s-secret:deploy:_/app\n" in text
    else:
        assert (
            "1 store entry in use" in text
            and "  vault:[secret]orders/all   1 repository (.), 1 place\n" in text
        )


@pytest.mark.parametrize(
    ("more", "kind", "said"),
    [
        (
            '        - name: DATABASE_URL\n          value: "postgres://app:$(DB_PASSWORD)@db"\n',
            "bound-not-read",
            "the file that binds it uses it again as $(NAME), so it may reach code under another name",
        ),
        (
            '      args: ["--password=$(DB_PASSWORD)"]\n',
            "bound-not-read",
            "the file that binds it uses it again as $(NAME), so it may reach code under another name",
        ),
        (
            '        - name: OTHER\n          value: "$(OTHER_NAME) $DB_PASSWORD ${DB_PASSWORD} $(DB_PASSWORD_2) $( DB_PASSWORD )"\n',
            "bound-not-named",
            "no code read in this repository names it",
        ),
    ],
)
def test_a_name_the_manifest_itself_hands_on_is_not_called_dead(tmp_path, more, kind, said):
    pod = (
        "apiVersion: v1\nkind: Pod\nmetadata: {name: a}\nspec:\n  containers:\n    - name: app\n      env:\n        - name: DB_PASSWORD\n          valueFrom:\n            secretKeyRef: {name: app, key: password}\n"
        + more
    )
    document = scan(
        write_tree(
            tmp_path,
            {
                "deploy/pod.yaml": pod,
                "other/pod.yaml": "note: $(DB_PASSWORD)\n",
                "app.py": "x = 1\n",
            },
        )
    )
    assert [
        (g["kind"], g["detail"]) for g in document["gaps"] if g["kind"].startswith("bound-")
    ] == [(kind, f"bound as DB_PASSWORD; {said}")]


@pytest.mark.parametrize(
    ("name", "code", "kind"),
    [
        (
            "APP_API_KEY",
            "class S(BaseSettings):\n    model_config = SettingsConfigDict(env_prefix='APP_')\n    api_key: str\n",
            "bound-not-read",
        ),
        ("STRIPE_KEY", "import os\nk = os.environ['STRIPE_' + 'KEY']\n", "bound-not-read"),
        (
            "DB__PASSWORD",
            "class Db(BaseModel):\n    password: str\nclass S(BaseSettings):\n    db: Db\n",
            "bound-not-read",
        ),
        ("A__B__C", "a = b = c = 1\n", "bound-not-read"),
        ("APP_API_KEY", "prefix = 'APP'\napi_key = 1\n", "bound-not-named"),
        ("APP_API_KEY", "prefix = 'APP_'\napi = key = 1\n", "bound-not-named"),
        ("APP_API_KEY", "prefix = 'APP_API'\n_key = 1\n", "bound-not-named"),
        ("DB__PASSWORD", "db = 1\n", "bound-not-named"),
    ],
)
def test_a_name_code_holds_in_parts_that_go_together_is_not_known_and_not_dead(
    tmp_path, name, code, kind
):
    document = scan(
        write_tree(
            tmp_path,
            {"job.json": f'{{"env": {{\n  "{name}": "{{{{secrets/s/k}}}}"\n}}}}\n', "app.py": code},
        )
    )
    found = [(g["kind"], g["detail"]) for g in document["gaps"] if g["kind"].startswith("bound-")]
    said = (
        "code in this repository holds it in parts that go together, in no form read as a read"
        if kind == "bound-not-read"
        else "no code read in this repository names it"
    )
    assert found == [(kind, f"bound as {name}; {said}")]
    assert link_module.in_parts("app_api_key", {"app_", "api_key"}) and not link_module.in_parts(
        "app_api_key", {"app", "api_key"}
    )


def test_a_graph_written_by_an_earlier_keylineage_says_so_in_its_audit():
    earlier = audit({"$keylineage": "graph", "schema": "1.0", "nodes": [], "edges": [], "gaps": []})
    assert (
        "\n  this graph was written by an earlier keylineage (schema 1.0, now 1.10): what it could not tell then is not in it. Scan again for a full audit.\n"
        in earlier
    )
    assert "(schema 1.4, now 1.10)" in audit(
        {"$keylineage": "graph", "schema": "1.4", "nodes": [], "edges": [], "gaps": []}
    )
    for schema in ("1.10", "2.0", "1", "", None, "1.x", ["1.0"]):
        assert "earlier keylineage" not in audit({"schema": schema, "nodes": []}), schema


def test_the_audit_command_takes_a_graph_and_nothing_else_that_keylineage_writes(tmp_path, capsys):
    probe = tmp_path / "probe.json"
    probe.write_text(to_json(PROBE))
    for command in (
        ["audit", str(probe)],
        ["diagram", str(probe)],
        ["explain", str(probe), "x"],
        ["ui", str(probe), "--out", str(tmp_path / "page.html")],
    ):
        assert main(command) == 1, command
        assert capsys.readouterr().err == "keylineage: the graph file is not a keylineage graph\n"
    assert not (tmp_path / "page.html").exists()


@pytest.mark.parametrize("command", ["audit", "diagram", "explain", "scan"])
def test_a_file_that_nests_too_deeply_to_parse_is_one_line_and_not_a_traceback(
    tmp_path, capsys, command
):
    deep = tmp_path / "deep.json"
    deep.write_text("[" * 200_000)
    tree = write_tree(tmp_path / "tree", {"a.yaml": "a: 1\n"})
    arguments = {
        "audit": ["audit", str(deep)],
        "diagram": ["diagram", str(deep)],
        "explain": ["explain", str(deep), "x"],
        "scan": ["scan", tree, "--probe", str(deep)],
    }[command]
    assert main(arguments) == 1
    kind = "probe" if command == "scan" else "graph"
    assert (
        capsys.readouterr().err
        == f"keylineage: the {kind} file nests too deeply to be one keylineage wrote\n"
    )


# --- Vault: what the probe cannot settle is not settled for it ------------------------------------------------


def test_a_reference_that_does_not_write_its_mount_is_joined_to_nothing_and_what_it_may_mean_is_not_called_unreferenced(
    tmp_path,
):
    (tmp_path / "vault.json").write_text(to_json(PROBE))
    code = "import hvac\nclient = hvac.Client()\na = client.secrets.kv.v2.read_secret_version(path='orders/forgotten')\nb = client.secrets.kv.v2.read_secret_version(path='elsewhere/x')\n"
    document = scan(
        write_tree(tmp_path / "tree", {"app.py": code}), probes=[load(str(tmp_path / "vault.json"))]
    )
    by_node = {g["node"]: (g["kind"], g["detail"]) for g in document["gaps"]}
    assert by_node["vault:[secret]orders/forgotten"] == (
        "mount-not-written",
        "stored; a reference that does not write its mount may mean it: vault:[]orders/forgotten",
    )
    assert by_node["vault:[secret]orders/api"][0] == "no-reference-read"
    assert [e for e in edges(document, "in-secret")] == []
    text = audit(document)
    assert (
        "  Stored, and possibly meant by a reference that does not write its mount (1)\n    vault:[secret]orders/forgotten   last written"
        not in text
    )
    assert (
        "  Stored, and possibly meant by a reference that does not write its mount (1)\n    vault:[secret]orders/forgotten"
        in text
    )


@pytest.mark.parametrize(
    "key", ["orders/forgotten", "secret/orders/forgotten", "secret/data/orders/forgotten"]
)
def test_a_key_under_a_store_that_states_no_mount_may_be_written_from_the_mount_down(tmp_path, key):
    (tmp_path / "vault.json").write_text(to_json(PROBE))
    store = STORE.replace("path: secret, ", "")
    secret = ONE_SECRET.replace("shared/token", key)
    document = scan(
        write_tree(tmp_path / "tree", {"deploy/store.yaml": store, "deploy/es.yaml": secret}),
        probes=[load(str(tmp_path / "vault.json"))],
    )
    assert [
        (g["kind"], g["detail"])
        for g in document["gaps"]
        if g["node"] == "vault:[secret]orders/forgotten"
    ] == [
        (
            "mount-not-written",
            f"stored; a reference that does not write its mount may mean it: vault:[]{key}",
        )
    ]


def test_a_name_the_probe_does_not_record_is_not_looked_for_and_so_is_not_called_absent(
    tmp_path, capsys
):

    record = json.loads(to_json(PROBE))
    record["mounts"][0]["names_not_plain"] = 2
    (tmp_path / "vault.json").write_text(to_json(record))
    values = "A: <path:secret/data/orders/svc:prod#password>\nB: <path:secret/data/orders/plain-and-absent#password>\nC: <path:secret/data/odd+folder/x#password>\n"
    document = scan(
        write_tree(tmp_path / "tree", {"values.yaml": values}),
        probes=[load(str(tmp_path / "vault.json"))],
        avp_backend="vault",
    )
    assert sorted(
        (g["node"], g["kind"], g["detail"])
        for g in document["gaps"]
        if g["node"].startswith("avp:")
    ) == [
        (
            "avp:secret/data/odd+folder/x#password",
            "not-probed",
            "referenced; its name is one the probe does not record, so it was not looked for",
        ),
        (
            "avp:secret/data/orders/plain-and-absent#password",
            "not-in-store",
            "referenced; its folder was listed and has no such secret",
        ),
        (
            "avp:secret/data/orders/svc:prod#password",
            "not-probed",
            "referenced; its name is one the probe does not record, so it was not looked for",
        ),
    ]
    said = {
        "$keylineage": "probe",
        "kind": "vault-kv",
        "server": "prod",
        "as": "me",
        "problems": [],
        "mounts": [
            {"mount": "secret", "version": "2", "folders": [], "secrets": [], "names_not_plain": 2}
        ],
    }
    assert vault_probe.summary(said) == (
        "prod (vault-kv) as me: 1 mounts, 0 secrets, 0 folders listed, 0 not listed, 0 not asked\n"
        "  secret (KV v2): 0 secrets\n"
        "    2 listed names are not plain and were set aside: a reference to one of them cannot be checked\n"
    )
    said["mounts"][0]["names_not_plain"] = 0
    assert "not plain" not in vault_probe.summary(said)


def test_text_from_a_probe_record_reaches_the_graph_on_one_line_and_no_longer_than_any_other_text(
    tmp_path,
):
    record = json.loads(to_json(PROBE))
    record |= {"server": "prod", "as": "x" * 500 + "\n\x1b[31m", "finished_at": "y\n" * 300}
    record["mounts"][0]["folders"][0]["asked_at"] = "z\t" * 400
    record["mounts"][0]["secrets"][0] |= {
        "updated_at": "u" * 999,
        "created_at": ["not", "text"],
        "versions": 10**400,
        "state": "s\r\n" * 200,
    }
    (tmp_path / "vault.json").write_text(to_json(record))
    document = scan(
        write_tree(tmp_path / "tree", {"a.yaml": "a: 1\n"}),
        probes=[load(str(tmp_path / "vault.json"))],
    )
    text = to_json(document)
    assert (
        "\\n" not in text.replace('"\n', "")
        and "\\u001b" not in text
        and "\\t" not in text
        and "\\r" not in text
    )
    values = [value for node in document["nodes"] for value in node["attrs"].values()] + [
        value for edge in document["edges"] for value in edge["attrs"].values()
    ]
    values += [place["text"] for edge in document["edges"] for place in edge["evidence"]] + [
        value for probe in document["probes"] for value in probe.values() if isinstance(value, str)
    ]
    assert values and max(len(value) for value in values) <= 200


def test_what_is_stored_and_referenced_by_nothing_is_in_no_repositorys_audit_even_when_there_is_only_one(
    tmp_path,
):
    (tmp_path / "vault.json").write_text(to_json(PROBE))
    root = write_tree(tmp_path / "tree", {"values.yaml": "A: <path:secret/data/orders/api#key>\n"})
    document = scan(root, probes=[load(str(tmp_path / "vault.json"))], avp_backend="vault")
    assert "vault:[secret]orders/forgotten" in audit(document)
    only = audit(document, ".")
    # Where a store keeps an entry is no reference to it: the probe's own file is not a place in any repository.
    assert (
        "forgotten" not in only
        and "0 dead candidates" in only
        and "  vault:[secret]orders/api   1 repository (.), 1 place" in only
    )


def test_what_a_databricks_probe_says_reaches_the_graph_no_longer_than_any_other_text(tmp_path):
    record = {
        "$keylineage": "probe", "schema": "1.0", "kind": "databricks-secret-scopes", "workspace": "w" * 500, "as": "me", "complete": True, "file": "scopes.json",
        "scopes": [{"scope": "ml", "outcome": "readable", "asked_at": "z " * 400, "backend_type": "B" * 300, "keyvault_dns_name": "k" * 300, "keys": [{"key": "token", "last_updated_ms": 1}]}],
    }  # fmt: skip
    document = scan(
        write_tree(tmp_path, {"job.json": '{"env": {\n  "TOKEN": "{{secrets/ml/token}}"\n}}\n'}),
        probes=[record],
    )
    texts = [place["text"] for edge in document["edges"] for place in edge["evidence"]] + [
        value for node in document["nodes"] for value in node["attrs"].values()
    ]
    assert (
        any(text.startswith("listed z z") for text in texts)
        and max(len(text) for text in texts) <= 200
    )


def test_a_reference_deeper_than_the_probe_goes_is_not_asked_and_so_not_called_absent(tmp_path):

    def folders(depth: int) -> list[dict]:
        return [
            {"path": "".join(f"d{level}/" for level in range(count)), "outcome": "listed"}
            for count in range(depth + 1)
        ]

    record = json.loads(to_json(PROBE))
    record["mounts"][0] |= {"folders": folders(VAULT_MAX_DEPTH), "secrets": []}
    (tmp_path / "vault.json").write_text(to_json(record))
    within = "/".join(f"d{level}" for level in range(VAULT_MAX_DEPTH))
    beyond = "/".join(f"d{level}" for level in range(VAULT_MAX_DEPTH + 1))
    values = f"WITHIN: <path:secret/data/{within}/missing#k>\nBEYOND: <path:secret/data/{beyond}/unknown#k>\n"
    document = scan(
        write_tree(tmp_path / "tree", {"values.yaml": values}),
        probes=[load(str(tmp_path / "vault.json"))],
        avp_backend="vault",
    )
    assert sorted((g["kind"], g["node"].count("/")) for g in document["gaps"]) == [
        ("not-in-store", VAULT_MAX_DEPTH + 2),
        ("not-probed", VAULT_MAX_DEPTH + 3),
    ]


def test_nothing_is_called_dead_through_an_entry_set_aside_as_config(tmp_path):
    es = (
        "apiVersion: external-secrets.io/v1beta1\nkind: ExternalSecret\n"
        "metadata: {name: cfg, namespace: prod}\n"
        "spec:\n  secretStoreRef: {name: vault, kind: SecretStore}\n  target: {name: cfg}\n  data:\n"
        "    - secretKey: AWS_REGION\n      remoteRef: {key: prod/payments-credentials}\n"
        "    - secretKey: LOG_LEVEL\n      remoteRef: {key: prod/stripe, property: api_key}\n"
    )
    document = scan(write_tree(tmp_path, {"deploy/store.yaml": STORE, "deploy/es.yaml": es}))

    text = audit(document)
    # The two keys are listed as config, so the entries behind them are not "referenced only by one of the above".
    assert "Config in secrets (2)" in text
    assert "Dead candidates" not in text and "through" not in text
    # With the keys counted as secrets, they are dead candidates and the entries are dead through them.
    shown = audit(document, include_non_secrets=True)
    assert "prod/stripe#api_key   through k8s-secret:deploy:prod/cfg#LOG_LEVEL" in shown
