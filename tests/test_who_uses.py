"""Item 30: who uses a key. What reaches one store entry, what each sends it to, and, apart, what may hold it too."""

from __future__ import annotations

from pathlib import Path

import pytest
import test_org_secret as org
from conftest import write_tree
from test_ui_investigation import _run_ui

from keylineage import copies, samekey, whouses
from keylineage.audit import audit
from keylineage.cli import main
from keylineage.scan import scan, to_json
from keylineage.ui import data, page

SAMPLE = Path(__file__).parent.parent / "examples"

OPENAI, STRIPE = "aws-sm:prod/shared/openai", "aws-sm:prod/shared/stripe"
STORE = """\
apiVersion: external-secrets.io/v1beta1
kind: SecretStore
metadata:
  name: aws-store
  namespace: prod
spec:
  provider:
    aws:
      service: SecretsManager
      region: us-east-1
"""


def external(name: str, remote: str, whole: bool = False) -> str:
    """An ExternalSecret that fills one key of a Secret, or the whole of it, from one remote key."""
    data = (
        f"  dataFrom:\n    - extract:\n        key: {remote}\n"
        if whole
        else f"  data:\n    - secretKey: key\n      remoteRef:\n        key: {remote}\n"
    )
    return f"""\
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: {name}
  namespace: prod
spec:
  secretStoreRef:
    name: aws-store
    kind: SecretStore
  target:
    name: {name}
{data}"""


def deployment(name: str, env: list[tuple[str, str]], whole: str = "") -> str:
    """A Deployment whose container takes each variable from the key `key` of a Secret, and maybe a whole Secret."""
    lines = "".join(
        f"            - name: {variable}\n              valueFrom:\n                secretKeyRef:\n"
        f"                  name: {secret}\n                  key: key\n"
        for variable, secret in env
    )
    taken = (
        f"          envFrom:\n            - secretRef:\n                name: {whole}\n"
        if whole
        else ""
    )
    return f"""\
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {name}
  namespace: prod
spec:
  template:
    spec:
      containers:
        - name: app
          image: example.com/{name}:latest
{taken}          env:
{lines}"""


API = """\
import os

import stripe
from fastapi import FastAPI
from openai import OpenAI

app = FastAPI()
client = OpenAI(api_key=os.environ["OPENAI_API_KEY"])
stripe.api_key = os.environ["STRIPE_SECRET_KEY"]


@app.post("/chat")
def chat():
    return client.chat.completions.create(model="m", messages=[])
"""
WORKER = """\
import os

import stripe
from openai import OpenAI

client = OpenAI(api_key=os.environ["OPENAI_API_KEY"])
stripe.api_key = os.environ["STRIPE_SECRET_KEY"]


def run():
    return client.embeddings.create(model="m", input="x")
"""
WEB = 'import Stripe from "stripe";\n\nexport const stripe = new Stripe(process.env.STRIPE_SECRET_KEY);\n'
# The plan's four repositories: an API with its own deployment, a worker whose deployment is a repository of its
# own (stated with --deploys), and a web app. The worker's Stripe key comes from a Secret nothing read fills, and
# the web app's is set only by an empty line of its example file.
FOUR = {
    "api/app/main.py": API,
    "api/deploy/store.yaml": STORE,
    "api/deploy/openai.yaml": external("openai", "prod/shared/openai"),
    "api/deploy/stripe.yaml": external("stripe", "prod/shared/stripe"),
    "api/deploy/api.yaml": deployment(
        "api", [("OPENAI_API_KEY", "openai"), ("STRIPE_SECRET_KEY", "stripe")]
    ),
    "worker/worker.py": WORKER,
    "deploy-worker/store.yaml": STORE,
    "deploy-worker/openai.yaml": external("openai", "prod/shared/openai"),
    "deploy-worker/worker.yaml": deployment(
        "worker", [("OPENAI_API_KEY", "openai"), ("STRIPE_SECRET_KEY", "stripe-manual")]
    ),
    "web/pay.ts": WEB,
    "web/.env.example": "STRIPE_SECRET_KEY=\n",
}
DEPLOYS = [("deploy-worker", "worker")]


def tree(tmp_path: Path, files: dict[str, str]) -> str:
    """A work folder: each top folder of it a repository."""
    root = write_tree(tmp_path / "work", files)
    for name in {rel.split("/", 1)[0] for rel in files}:
        (tmp_path / "work" / name / ".git").mkdir(exist_ok=True)
    return root


def four(tmp_path: Path, **more: object) -> dict:
    return scan(tree(tmp_path, FOUR), deploys=DEPLOYS, **more)


def answer(document: dict, name: str) -> str:
    return whouses.render(whouses.who_uses(document, whouses.resolve(document, name)))


def test_a_shared_entry_names_each_service_its_files_and_the_operation_each_calls(tmp_path):
    assert answer(four(tmp_path), OPENAI) == (
        "keylineage who-uses: aws-sm:prod/shared/openai  (aws-secretsmanager)\n"
        "\n"
        "Uses it: 3 repositories (api, deploy-worker, worker)\n"
        "  api\n"
        "    fills  k8s-secret:api/deploy:prod/openai#key   api/deploy/openai.yaml:15\n"
        "    env OPENAI_API_KEY  workload:api/deploy:Deployment/prod/api   api/deploy/api.yaml:16\n"
        "    read as  env:api:OPENAI_API_KEY   api/deploy/api.yaml:16\n"
        "      read by  file:api/app/main.py   api/app/main.py:8\n"
        "      sent to  operation:openai:chat.completions.create   api/app/main.py:14\n"
        "      called by  route:api:POST:/chat -> operation:openai:chat.completions.create   api/app/main.py:14\n"
        "  deploy-worker\n"
        "    fills  k8s-secret:deploy-worker:prod/openai#key   deploy-worker/openai.yaml:15\n"
        "    env OPENAI_API_KEY  workload:deploy-worker:Deployment/prod/worker   deploy-worker/worker.yaml:16\n"
        # Through what was stated: the deployment is a repository of its own, and the code it deploys is the worker's.
        "  worker\n"
        "    read as  env:worker:OPENAI_API_KEY (stated: deploys)   deploy-worker/worker.yaml:16\n"
        "      read by  file:worker/worker.py   worker/worker.py:6\n"
        "      sent to  operation:openai:embeddings.create   worker/worker.py:11\n"
    )


def test_a_read_of_the_same_name_sent_to_the_same_provider_and_tied_to_no_entry_is_possible(
    tmp_path,
):
    document = four(tmp_path)

    assert answer(document, STRIPE) == (
        "keylineage who-uses: aws-sm:prod/shared/stripe  (aws-secretsmanager)\n"
        "\n"
        "Uses it: 1 repository (api)\n"
        "  api\n"
        "    fills  k8s-secret:api/deploy:prod/stripe#key   api/deploy/stripe.yaml:15\n"
        "    env STRIPE_SECRET_KEY  workload:api/deploy:Deployment/prod/api   api/deploy/api.yaml:21\n"
        "    read as  env:api:STRIPE_SECRET_KEY   api/deploy/api.yaml:21\n"
        "      read by  file:api/app/main.py   api/app/main.py:9\n"
        "      sent to  provider:stripe   api/app/main.py:9\n"
        "Possibly also (2): may hold the same key; not joined to this entry, and counted nowhere\n"
        "  env:web:STRIPE_SECRET_KEY   the same name, sent to the same place (provider:stripe); set only in web/.env.example (empty)\n"
        "    read by  file:web/pay.ts   web/pay.ts:3\n"
        "    sent to  provider:stripe   web/pay.ts:3\n"
        "  env:worker:STRIPE_SECRET_KEY   the same name, sent to the same place (provider:stripe); bound to k8s-secret:deploy-worker:prod/stripe-manual#key, which nothing read fills\n"
        "    read by  file:worker/worker.py   worker/worker.py:7\n"
        "    sent to  provider:stripe   worker/worker.py:7\n"
    )
    # Counted nowhere: the audit names the one repository that the files show, and no edge ties the others to the entry.
    assert "  aws-sm:prod/shared/stripe   1 repository (api), 1 place\n" in audit(document)
    assert not [
        edge
        for edge in document["edges"]
        if edge["src"] in ("env:web:STRIPE_SECRET_KEY", "env:worker:STRIPE_SECRET_KEY")
        and "prod/stripe#" in edge["dst"]
    ]
    assert "uses" not in "".join(
        item["why"] for item in whouses.who_uses(document, STRIPE)["possibly"]
    )


def test_the_audit_and_who_uses_name_the_same_repositories(tmp_path):
    document = four(tmp_path)

    for entry, named in ((OPENAI, "api, deploy-worker, worker"), (STRIPE, "api")):
        count = "1 repository" if "," not in named else "3 repositories"
        assert f"  {entry}   {count} ({named}), " in audit(document)
        assert f"Uses it: {count} ({named})\n" in answer(document, entry)


def test_an_entry_is_named_in_full_or_by_text_one_id_alone_holds(tmp_path):
    document = four(tmp_path)

    assert whouses.entries(document) == [OPENAI, STRIPE]
    assert whouses.resolve(document, STRIPE) == whouses.resolve(document, "stripe") == STRIPE
    with pytest.raises(ValueError, match=r"no store entry's id contains 'pinecone'"):
        whouses.resolve(document, "pinecone")
    with pytest.raises(ValueError, match=r"no store entry's id contains ''"):
        whouses.resolve(document, "")
    with pytest.raises(ValueError) as refused:
        whouses.resolve(document, "prod/shared")
    assert str(refused.value) == (
        f"'prod/shared' is in the id of 2 store entries; name one in full: {OPENAI}, {STRIPE}"
    )
    # A name code reads is no store entry, however it is spelled.
    with pytest.raises(ValueError, match="no store entry's id contains 'env:api'"):
        whouses.resolve(document, "env:api")


def test_more_entries_than_fit_a_line_are_counted(tmp_path):
    nodes = [{"id": f"vault:app/{n:02}", "kind": "vault", "attrs": {}} for n in range(12)]
    nodes.append(
        {
            "id": "gh-secret:.:GITHUB_TOKEN",
            "kind": "github-actions-secret",
            "attrs": {"automatic": "yes"},
        }
    )

    with pytest.raises(ValueError) as refused:
        whouses.resolve({"nodes": nodes}, "app/")
    assert str(refused.value).endswith("vault:app/08, vault:app/09 (+2 more)")
    # GitHub's own token for a run is no stored entry.
    assert "gh-secret:.:GITHUB_TOKEN" not in whouses.entries({"nodes": nodes})
    # An id written in full is that entry, though other ids begin with it.
    short = {"id": "vault:app/0", "kind": "vault", "attrs": {}}
    assert whouses.resolve({"nodes": [*nodes, short]}, "vault:app/0") == "vault:app/0"


def test_a_reference_nothing_read_uses_is_listed_and_is_no_consumer(tmp_path):
    files = {
        "app/store.yaml": STORE,
        "app/unread.yaml": external("unread", "prod/unread"),
        "app/bound.yaml": external("bound", "prod/bound"),
        # One Secret no workload reads, and one a workload binds to a name its code never holds.
        "app/deploy.yaml": deployment("app", [("NEVER_NAMED", "bound")]),
        "app/main.py": "import os\n",
    }
    document = scan(tree(tmp_path, files))

    assert answer(document, "prod/unread") == (
        "keylineage who-uses: aws-sm:prod/unread  (aws-secretsmanager)\n"
        "\n"
        "Uses it: nothing that was read\n"
        "References nothing read uses (1): listed, and no consumer\n"
        "  synced-from  k8s-secret:app:prod/unread#key   app/unread.yaml:15\n"
    )
    assert "Uses it: nothing that was read\n" in answer(document, "prod/bound")
    assert "  synced-from  k8s-secret:app:prod/bound#key   app/bound.yaml:15\n" in answer(
        document, "prod/bound"
    )


def test_a_whole_secret_is_read_through_each_key_of_it_and_a_key_through_its_whole(tmp_path):
    files = {
        "app/store.yaml": STORE,
        "app/all.yaml": external("all", "prod/all", whole=True),
        "app/one.yaml": external("one", "prod/one"),
        "app/deploy.yaml": deployment("app", [("API_TOKEN", "all")], whole="one"),
        "app/main.py": 'import os\nos.environ["API_TOKEN"]\nos.environ["key"]\n',
    }
    document = scan(tree(tmp_path, files))

    # The entry fills the whole Secret; the workload takes one key of it, and the name is bound to that key.
    assert answer(document, "prod/all") == (
        "keylineage who-uses: aws-sm:prod/all  (aws-secretsmanager)\n"
        "\n"
        "Uses it: 1 repository (app)\n"
        "  app\n"
        "    fills  k8s-secret:app:prod/all   app/all.yaml:14\n"
        "    env API_TOKEN  workload:app:Deployment/prod/app   app/deploy.yaml:19\n"
        "    read as  env:app:API_TOKEN   app/deploy.yaml:19\n"
        "      read by  file:app/main.py   app/main.py:2\n"
    )
    # The entry fills one key; the workload takes the whole Secret.
    assert (
        "    fills  k8s-secret:app:prod/one#key   app/one.yaml:15\n"
        "    env-from  workload:app:Deployment/prod/app   app/deploy.yaml:14\n"
    ) in answer(document, "prod/one")


def test_code_that_reads_the_entry_itself_and_sends_it_on_is_a_consumer(tmp_path):
    code = """\
import boto3
from openai import OpenAI

held = boto3.client("secretsmanager").get_secret_value(SecretId="prod/direct")
client = OpenAI(api_key=held)
"""
    document = scan(tree(tmp_path, {"jobs/run.py": code}))

    assert answer(document, "prod/direct") == (
        "keylineage who-uses: aws-sm:prod/direct  (aws-secretsmanager)\n"
        "\n"
        "Uses it: 1 repository (jobs)\n"
        "  jobs\n"
        "    reads  file:jobs/run.py   jobs/run.py:4\n"
        "    sent to  provider:openai   jobs/run.py:5\n"
    )


def test_each_copy_of_the_credential_is_asked_the_same_and_its_names_are_not_possible(tmp_path):
    files = FOUR | {
        "billing/deploy/store.yaml": STORE,
        "billing/deploy/stripe.yaml": external("stripe", "prod/other/stripe"),
        "billing/deploy/billing.yaml": deployment("billing", [("STRIPE_SECRET_KEY", "stripe")]),
        "billing/bill.py": 'import os\nimport stripe\n\nstripe.api_key = os.environ["STRIPE_SECRET_KEY"]\n',
    }
    stated = tmp_path / "copies.toml"
    stated.write_text(f'[copies]\nstripe-live = ["{STRIPE}", "aws-sm:prod/other/stripe"]\n')
    document = scan(tree(tmp_path, files), deploys=DEPLOYS, copies=copies.load(str(stated)))

    text = answer(document, STRIPE)
    assert (
        "Copy of stripe-live, aws-sm:prod/other/stripe: 1 repository (billing)\n"
        "  billing\n"
        "    fills  k8s-secret:billing/deploy:prod/stripe#key   billing/deploy/stripe.yaml:15\n"
        "    env STRIPE_SECRET_KEY  workload:billing/deploy:Deployment/prod/billing   billing/deploy/billing.yaml:16\n"
        "    read as  env:billing:STRIPE_SECRET_KEY   billing/deploy/billing.yaml:16\n"
        "      read by  file:billing/bill.py   billing/bill.py:4\n"
        "      sent to  provider:stripe   billing/bill.py:4\n"
    ) in text
    # Each other copy once, and the entry is no copy of itself.
    assert text.count("Copy of ") == 1
    # A copy's consumer is the credential's, not a read that may hold it.
    assert (
        "Possibly also (2)" in text and "env:billing:STRIPE_SECRET_KEY   the same name" not in text
    )
    # And asked of the copy, the first entry is its copy in turn.
    assert f"Copy of stripe-live, {STRIPE}: 1 repository (api)\n" in answer(document, "prod/other")


def test_a_link_that_is_one_of_several_places_a_name_is_set_says_so(tmp_path):
    files = {
        "app/main.py": 'import os\nos.environ["API_TOKEN"]\n',
        "app/deploy/store.yaml": STORE,
        "app/deploy/a.yaml": external("staging", "staging/token"),
        "app/deploy/b.yaml": external("live", "prod/token"),
        "app/deploy/one.yaml": deployment("one", [("API_TOKEN", "staging")]),
        "app/deploy/two.yaml": deployment("two", [("API_TOKEN", "live")]),
    }
    document = scan(tree(tmp_path, files))

    assert (
        "    read as  env:app:API_TOKEN [one of several: workload:app/deploy:Deployment/prod/two]   app/deploy/two.yaml:16\n"
        "      read by  file:app/main.py   app/main.py:2\n"
    ) in answer(document, "prod/token")


SAME = [
    # What the other read is bound to or sent to, and whether it is then listed as possible.
    ("nothing binds it", {}, True),
    (
        "bound to another entry",
        {
            "web/deploy/store.yaml": STORE,
            "web/deploy/stripe.yaml": external("stripe", "prod/web/stripe"),
            "web/deploy/web.yaml": deployment("web", [("STRIPE_SECRET_KEY", "stripe")]),
        },
        False,
    ),
    (
        "sent to another provider",
        {
            "web/pay.py": "import os\nfrom openai import OpenAI\n\nOpenAI(api_key=os.environ['STRIPE_SECRET_KEY'])\n"
        },
        False,
    ),
    ("sent nowhere", {"web/pay.py": "import os\nos.environ['STRIPE_SECRET_KEY']\n"}, False),
    (
        "bound straight to a store entry",
        {
            "web/.github/workflows/ci.yml": (
                "on: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n"
                "      - run: python pay.py\n        env:\n"
                "          STRIPE_SECRET_KEY: ${{ secrets.STRIPE }}\n"
            )
        },
        False,
    ),
    (
        "another name",
        {"web/pay.py": "import os\nimport stripe\n\nstripe.api_key = os.environ['STRIPE_KEY']\n"},
        False,
    ),
]


@pytest.mark.parametrize(("what", "files", "listed"), SAME, ids=[case[0] for case in SAME])
def test_only_the_same_name_sent_to_the_same_place_and_traced_to_no_entry_is_possible(
    tmp_path, what, files, listed
):
    base = {
        "api/app/main.py": API,
        "api/deploy/store.yaml": STORE,
        "api/deploy/stripe.yaml": external("stripe", "prod/shared/stripe"),
        "api/deploy/api.yaml": deployment("api", [("STRIPE_SECRET_KEY", "stripe")]),
        "web/pay.py": "import os\nimport stripe\n\nstripe.api_key = os.environ['STRIPE_SECRET_KEY']\n",
    }
    found = whouses.who_uses(scan(tree(tmp_path, base | files)), STRIPE)

    assert [item["node"] for item in found["possibly"]] == (
        ["env:web:STRIPE_SECRET_KEY"] if listed else []
    )
    if listed:
        assert found["possibly"][0]["why"] == (
            "the same name, sent to the same place (provider:stripe); nothing read binds it"
        )
        assert found["possibly"][0]["repository"] == "web"


# --- GitHub: the same name, where the listings could not tell whose it is ---------------------------

WORKFLOW = """\
on: [push]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: acme/deploy-action@v1
        with:
          token: ${{ secrets.DEPLOY_TOKEN }}
"""


def listing(names: tuple = (), outcome: str = "listed") -> dict:
    return {
        "outcome": outcome,
        "said": "",
        "asked_at": "",
        "command": [],
        "exit_code": 0,
        "secrets": [{"name": name, "updated_at": ""} for name in names],
        "names_not_plain": 0,
    }


def github(repositories: dict[str, tuple], organisation: str = "not-listed") -> dict:
    """A probe of GitHub Actions secrets: each repository's own, with no environments, and its organisation's listing."""
    return {
        "$keylineage": "probe",
        "kind": "github-actions-secrets",
        "host": "github.com",
        "file": "gh.json",
        "complete": True,
        "repositories": [
            {"repository": name}
            | listing(names)
            | {"environments": listing() | {"names": []}, "environment_secrets": []}
            for name, names in repositories.items()
        ],
        "organisations": [
            {"owner": owner} | listing(outcome=organisation)
            for owner in sorted({name.split("/")[0] for name in repositories})
        ],
    }


def hosted(tmp_path: Path, names: tuple[str, ...]) -> str:
    root = write_tree(
        tmp_path / "work",
        {f"github.com/{name}/.github/workflows/ci.yml": WORKFLOW for name in names},
    )
    for name in names:
        (tmp_path / "work" / "github.com" / name / ".git").mkdir()
    return root


def test_a_secret_two_repositories_of_one_owner_name_and_none_is_seen_to_store_may_be_one(tmp_path):
    names = ("acme/api", "acme/worker", "other/api")
    document = scan(hosted(tmp_path, names), probes=[github({name: () for name in names})])

    assert answer(document, "gh-secret:github.com/acme/api:DEPLOY_TOKEN") == (
        "keylineage who-uses: gh-secret:github.com/acme/api:DEPLOY_TOKEN  (github-actions-secret)\n"
        "  not-visible: referenced; the repository does not store it, and this login could not list the organisation's secrets\n"
        "\n"
        "Uses it: 1 repository (github.com/acme/api)\n"
        "  github.com/acme/api\n"
        "    reads  file:github.com/acme/api/.github/workflows/ci.yml   github.com/acme/api/.github/workflows/ci.yml:8\n"
        "    sent to  action:acme/deploy-action   github.com/acme/api/.github/workflows/ci.yml:8\n"
        "Possibly also (1): may hold the same key; not joined to this entry, and counted nowhere\n"
        "  gh-secret:github.com/acme/worker:DEPLOY_TOKEN   the same name in another repository of github.com/acme, and where either is stored could not be seen: it may be one secret of the organisation's\n"
        "    reads  file:github.com/acme/worker/.github/workflows/ci.yml   github.com/acme/worker/.github/workflows/ci.yml:8\n"
        "    sent to  action:acme/deploy-action   github.com/acme/worker/.github/workflows/ci.yml:8\n"
    )


def test_a_secret_a_repository_is_seen_to_store_is_its_own_and_no_other_may_be_it(tmp_path):
    names = ("acme/api", "acme/worker")
    probe = github({"acme/api": ("DEPLOY_TOKEN",), "acme/worker": ()})
    document = scan(hosted(tmp_path, names), probes=[probe])

    for name in names:
        found = whouses.who_uses(document, f"gh-secret:github.com/{name}:DEPLOY_TOKEN")
        assert found["possibly"] == []


def test_a_repository_not_under_an_owner_has_no_other_of_its_organisation(tmp_path):
    # Two checkouts side by side, with no host and owner above them: nothing says they are of one organisation.
    root = write_tree(
        tmp_path / "work",
        {f"{name}/.github/workflows/ci.yml": WORKFLOW for name in ("api", "worker")},
    )
    for name in ("api", "worker"):
        (tmp_path / "work" / name / ".git").mkdir()
    probe = github({"acme/api": (), "acme/worker": ()})
    stated = [("api", "github.com/acme/api"), ("worker", "github.com/acme/worker")]
    document = scan(root, probes=[probe], addresses=stated)

    assert {gap["kind"] for gap in document["gaps"]} == {"not-visible"}
    assert whouses.who_uses(document, "gh-secret:api:DEPLOY_TOKEN")["possibly"] == []


def node(node_id: str, kind: str, **attrs: str) -> dict:
    return {"id": node_id, "kind": kind, "attrs": attrs}


def edge(src: str, dst: str, kind: str, place: str = "", name: str = "", **attrs: str) -> dict:
    """An edge of a graph written out by hand; `place` is the file and line it was read at, or the record it is from."""
    file, _, line = place.partition(":")
    reader = "probe.github-actions-secrets" if file.endswith(".json") else "a.reader"
    return {
        "src": src,
        "dst": dst,
        "kind": kind,
        "name": name,
        "attrs": attrs,
        "evidence": [{"file": file, "line": int(line or 1), "reader": reader, "text": ""}]
        if file
        else [],
    }


def test_a_repositorys_own_secret_that_says_its_organisation_holds_the_name_may_be_given_the_organisations():
    shared = "gh-org-secret:github.com/acme:TOKEN"
    own, other, elsewhere = (
        f"gh-secret:github.com/{name}:TOKEN" for name in ("acme/api", "acme/web", "ghe/api")
    )
    secret = "github-actions-secret"
    document = {
        "repositories": ["github.com/acme/api", "github.com/acme/web"],
        "nodes": [
            node(
                shared,
                secret,
                host="github.com",
                organisation="acme",
                name="TOKEN",
                level="organisation",
            ),
            node(own, secret, repository="github.com/acme/api", name="TOKEN"),
            node(other, secret, repository="github.com/acme/web", name="TOKEN"),
            node(elsewhere, secret, repository="ghe.example/acme/api", name="TOKEN"),
            node(
                "gh-secret:github.com/acme/api:OTHER",
                secret,
                repository="github.com/acme/api",
                name="OTHER",
            ),
            node("gh-store:github.com/acme/api", "github-store", host="github.com"),
            node("gh-store:github.com/acme/web", "github-store", host="github.com"),
            node("gh-store:ghe.example/acme/api", "github-store", host="ghe.example"),
            node("gh-org-store:github.com/acme", "github-store", host="github.com"),
        ],
        "edges": [
            edge(
                shared,
                "gh-org-store:github.com/acme",
                "in-store",
                "gh.json:1",
                level="organisation acme",
            ),
            # One repository stores the name itself and says its organisation holds it too; one only stores its own.
            edge(own, "gh-store:github.com/acme/api", "in-store", "gh.json:1", level="repository"),
            edge(
                own,
                "gh-store:github.com/acme/api",
                "in-store",
                "gh.json:1",
                level="organisation acme",
            ),
            edge(
                other, "gh-store:github.com/acme/web", "in-store", "gh.json:1", level="repository"
            ),
            # The same owner's name on another host is another organisation.
            edge(
                elsewhere,
                "gh-store:ghe.example/acme/api",
                "in-store",
                "gh.json:1",
                level="organisation acme",
            ),
            edge(
                "gh-secret:github.com/acme/api:OTHER",
                "gh-store:github.com/acme/api",
                "in-store",
                "gh.json:1",
                level="organisation acme",
            ),
            edge(
                "file:github.com/acme/api/ci.yml",
                own,
                "sets",
                "github.com/acme/api/ci.yml:4",
                "GH_TOKEN",
            ),
        ],
        "gaps": [],
    }

    assert whouses.render(whouses.who_uses(document, shared)) == (
        f"keylineage who-uses: {shared}  (github-actions-secret)\n"
        "\n"
        "Uses it: nothing that was read\n"
        "Possibly also (1): may hold the same key; not joined to this entry, and counted nowhere\n"
        f"  {own}   a repository's own secret of this name, which its organisation holds too: a job there may be given this one\n"
        "    sets GH_TOKEN  file:github.com/acme/api/ci.yml   github.com/acme/api/ci.yml:4\n"
    )
    # Only a GitHub secret is asked this, and a repository's own is asked the other question.
    assert whouses.who_uses(document, own)["possibly"] == []


def test_a_read_a_stores_own_log_shows_is_a_consumer_of_no_repository_and_places_are_bounded():
    entry = "vault:[secret]app/key"
    document = {
        "repositories": ["."],
        "nodes": [
            node(entry, "vault"),
            node("vault:[secret]app/key#field", "vault"),
            node("runtime-reader:vault:ci@10.0.0.1", "runtime-reader"),
            node("shell-env:.:TOKEN", "shell-env", repository=".", name="TOKEN"),
            node("file:.mcp.json", "file", path=".mcp.json"),
        ],
        "edges": [
            edge("vault:[secret]app/key#field", entry, "in-secret"),
            edge("runtime-reader:vault:ci@10.0.0.1", entry, "read-at-runtime"),
            # A name an MCP server is given, bound to a field of the entry, and read at more places than a line lists.
            edge("shell-env:.:TOKEN", "vault:[secret]app/key#field", "bound-to", ".mcp.json:3"),
            {
                "src": "file:.mcp.json",
                "dst": "shell-env:.:TOKEN",
                "kind": "reads",
                "attrs": {"how": "handler"},
                "evidence": [{"file": ".mcp.json", "line": n} for n in (9, 2, 2, 4, 5, 6, 7, 8)],
            },
        ],
        "gaps": [],
    }

    assert whouses.render(whouses.who_uses(document, entry)) == (
        f"keylineage who-uses: {entry}  (vault)\n"
        "\n"
        "Uses it: 1 repository (.)\n"
        "  in no repository\n"
        "    read-at-runtime  runtime-reader:vault:ci@10.0.0.1\n"
        "  .\n"
        "    read as  shell-env:.:TOKEN   .mcp.json:3\n"
        "      read by  file:.mcp.json (handler)   .mcp.json:2, .mcp.json:4, .mcp.json:5, .mcp.json:6, .mcp.json:7, +2 more\n"
    )
    # Read by a record alone: no repository's, and still a use.
    del document["edges"][2:]
    assert "Uses it: a record\n  in no repository\n" in whouses.render(
        whouses.who_uses(document, entry)
    )


# --- What a person said of a read ---------------------------------------------------------------------

SAID = f"""\
[same]
"{STRIPE}" = ["env:worker:STRIPE_SECRET_KEY", "env:gone:STRIPE_KEY"]

[other]
"{STRIPE}" = ['env:web:STRIPE_SECRET_KEY']
"{OPENAI}" = ["env:web:OPENAI_API_KEY"]
"""


def statement(tmp_path: Path, text: str = SAID) -> dict:
    path = tmp_path / "same-key.toml"
    path.write_text(text)
    return samekey.load(str(path))


def test_what_a_person_said_of_a_read_is_shown_as_said_and_is_no_longer_put_as_a_question(tmp_path):
    document = four(tmp_path, same_key=statement(tmp_path))

    assert answer(document, STRIPE).split("sent to  provider:stripe   api/app/main.py:9\n", 1)[
        1
    ] == (
        "Stated to hold this key (2): what a person said, not what the files show\n"
        "  env:gone:STRIPE_KEY   same-key.toml:2   no such read is in this graph\n"
        "  env:worker:STRIPE_SECRET_KEY   same-key.toml:2\n"
        "    read by  file:worker/worker.py   worker/worker.py:7\n"
        "    sent to  provider:stripe   worker/worker.py:7\n"
        "Stated to hold another key (1): what a person said, not what the files show\n"
        "  env:web:STRIPE_SECRET_KEY   same-key.toml:5\n"
        "    read by  file:web/pay.ts   web/pay.ts:3\n"
        "    sent to  provider:stripe   web/pay.ts:3\n"
    )
    # Said of one entry, and of no other.
    assert "Stated" not in answer(four(tmp_path / "again"), STRIPE)
    assert "env:worker" not in answer(document, OPENAI).split("Stated", 1)[1]


def test_a_statement_joins_nothing_and_the_graph_keeps_it_as_it_was_said(tmp_path):
    plain, stated = four(tmp_path / "a"), four(tmp_path / "b", same_key=statement(tmp_path))

    assert stated["stated"]["same_key"] == {
        "file": "same-key.toml",
        "reads": [
            {"entry": OPENAI, "read": "env:web:OPENAI_API_KEY", "same": False, "line": 6},
            {"entry": STRIPE, "read": "env:gone:STRIPE_KEY", "same": True, "line": 2},
            {"entry": STRIPE, "read": "env:web:STRIPE_SECRET_KEY", "same": False, "line": 5},
            {"entry": STRIPE, "read": "env:worker:STRIPE_SECRET_KEY", "same": True, "line": 2},
        ],
    }
    assert "same_key" not in plain["stated"]
    # No edge, no gap and no count is other than without it; the audit says only that it was stated.
    assert [stated[part] for part in ("nodes", "edges", "gaps")] == [
        plain[part] for part in ("nodes", "edges", "gaps")
    ]
    said = "  stated: which reads hold an entry's key, or another, in same-key.toml: who-uses shows them, and nothing here counts them\n"
    assert audit(stated).replace(said, "") == audit(plain) and said in audit(stated)


REFUSED = [
    ("", "a statement of reads has a [same] table, an [other] table, or both"),
    ('same = "x"\n', "a statement of reads has a [same] table"),
    (
        '[same]\n"aws-sm:a" = ["env:r:N"]\n[other]\n"aws-sm:b" = 1\n',
        "the reads are written as a list",
    ),
    ('other = 3\n[same]\n"aws-sm:a" = ["env:r:N"]\n', "a statement of reads has a [same] table"),
    ("[same\n", "same-key.toml is not TOML"),
    (
        '[same]\n"env:r:N" = ["env:r:N"]\n',
        "[same]: 'env:r:N' is not a store entry as the audit names one",
    ),
    ('[same]\n"aws-sm: " = ["env:r:N"]\n', "is not a store entry as the audit names one"),
    ('[same]\nplain = ["env:r:N"]\n', "[same]: 'plain' is not a store entry"),
    (f'[same]\n"aws-sm:{"a" * 600}" = ["env:r:N"]\n', "is not a store entry"),
    ('[other]\n"aws-sm:a" = []\n', "[other] aws-sm:a: the reads are written as a list"),
    ('[other]\n"aws-sm:a" = "env:r:N"\n', "[other] aws-sm:a: the reads are written as a list"),
    (
        '[same]\n"aws-sm:a" = ["file:r/app.py"]\n',
        "'file:r/app.py' is not a read as who-uses names one (env:, shell-env:, gh-secret:)",
    ),
    ('[same]\n"aws-sm:a" = [3]\n', "'3' is not a read as who-uses names one"),
    ('[same]\n"aws-sm:a" = ["env: "]\n', "is not a read as who-uses names one"),
    (
        '[same]\n"aws-sm:a" = ["env:r:\\u202eN"]\n',
        "[same] aws-sm:a: an entry holds a control, invisible or format character (U+202E): remove it",
    ),
    (
        '[same]\n"aws-sm:a\\u2800" = ["env:r"]\n',
        "[same]: an entry holds a control, invisible or format character (U+2800): remove it",
    ),
    (
        '[same]\n"aws-sm:a" = ["env:r:N"]\n[other]\n"aws-sm:a" = ["env:r:N"]\n',
        "env:r:N is stated of aws-sm:a under [same] and under [other]: say it once",
    ),
]


@pytest.mark.parametrize(("text", "said"), REFUSED)
def test_a_statement_that_is_not_as_one_is_written_is_refused(tmp_path, text, said):
    with pytest.raises(ValueError) as refused:
        statement(tmp_path, text)
    assert said in str(refused.value)


def test_a_statement_is_a_bounded_file_of_text_and_takes_each_kind_of_read(tmp_path):
    large = tmp_path / "large.toml"
    large.write_bytes(b"#" * (1024 * 1024 + 1))
    with pytest.raises(ValueError, match=r"large\.toml is larger than a statement can be"):
        samekey.load(str(large))
    binary = tmp_path / "binary.toml"
    binary.write_bytes(b"\xff\xfe")
    with pytest.raises(ValueError, match=r"binary\.toml is not TOML"):
        samekey.load(str(binary))
    # One table alone is a statement; a read not written in quotes on a line of its own is said to be on the first.
    text = '[same]\n"gh-secret:acme/api:TOKEN" = [\n  "gh-secret:acme/web:TOKEN", "shell-env:.:TOKEN"]\n'
    assert statement(tmp_path, text)["reads"] == [
        {
            "entry": "gh-secret:acme/api:TOKEN",
            "read": "gh-secret:acme/web:TOKEN",
            "same": True,
            "line": 3,
        },
        {"entry": "gh-secret:acme/api:TOKEN", "read": "shell-env:.:TOKEN", "same": True, "line": 3},
    ]
    escaped = '[other]\n"aws-sm:a" = ["env:r:\\u004e"]\n'
    assert statement(tmp_path, escaped)["reads"] == [
        {"entry": "aws-sm:a", "read": "env:r:N", "same": False, "line": 1}
    ]


# --- The command, the plans and the page ------------------------------------------------------------


def test_the_command_answers_from_a_directory_or_a_saved_graph_and_says_what_it_cannot(
    tmp_path, capsys
):
    root = tree(tmp_path, FOUR)
    said = tmp_path / "same-key.toml"
    said.write_text(SAID)
    stated = ["--deploys", "deploy-worker=worker", "--same-key", str(said)]

    assert main(["who-uses", root, "prod/shared/stripe", *stated]) == 0
    from_tree = capsys.readouterr().out
    assert from_tree.startswith(
        "keylineage who-uses: aws-sm:prod/shared/stripe  (aws-secretsmanager)\n"
    )
    assert "Stated to hold this key (2)" in from_tree and "Possibly also" not in from_tree

    saved = tmp_path / "graph.json"
    assert main(["scan", root, "--json", str(saved), *stated]) == 0
    capsys.readouterr()
    assert main(["who-uses", str(saved), STRIPE]) == 0
    assert capsys.readouterr().out == from_tree

    # What was stated is joined when the tree is read: a saved graph has it, or does not.
    assert main(["who-uses", str(saved), STRIPE, "--same-key", str(said)]) == 1
    assert "this graph was already made" in capsys.readouterr().err
    assert main(["audit", str(saved), "--same-key", str(said)]) == 1
    assert "this graph was already made" in capsys.readouterr().err
    assert main(["who-uses", str(saved), "prod/shared"]) == 1
    assert "is in the id of 2 store entries; name one in full" in capsys.readouterr().err
    assert main(["who-uses", str(saved), "nothing-like-it"]) == 1
    assert "keylineage: no store entry's id contains 'nothing-like-it'" in capsys.readouterr().err
    assert main(["audit", root, *stated]) == 0
    assert "stated: which reads hold an entry's key" in capsys.readouterr().out


def test_a_cleanup_plan_says_who_uses_each_entry_over_its_hash(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("VAULT_ADDR", "https://vault.example.com:8200")
    entry = "vault:[secret]ml/old-openai"
    said = tmp_path / "same-key.toml"
    said.write_text(f'[same]\n"{entry}" = ["env:.:OPENAI_API_KEY"]\n')
    source = [
        str(SAMPLE / "sample"),
        "--probe",
        str(SAMPLE / "sample.vault-probe.json"),
        "--avp-backend",
        "vault",
    ]

    code = main(
        ["clean", "plan", *source, "--same-key", str(said), "--entry", entry, "--entry", entry]
    )
    out = capsys.readouterr()

    assert code == 0, out.err
    above, below = out.out.split("plan hash: ", 1)
    # Once for an entry named twice, and before the hash that is approved.
    assert above.endswith(
        "\n"
        f"Who uses {entry} (not part of the plan):\n"
        "  Uses it: nothing that was read\n"
        "  Stated to hold this key (1): what a person said, not what the files show\n"
        "    env:.:OPENAI_API_KEY   same-key.toml:2\n"
        "      read by  file:web/server.ts   web/server.ts:7\n"
        "      sent to  operation:openai:chat.completions.create   web/server.ts:23\n"
        "      called by  route:.:POST:/v2/summaries -> operation:openai:chat.completions.create   web/server.ts:23\n"
        "\n"
    )
    assert above.count("Who uses ") == 1 and len(below.split("\n", 1)[0]) == 64
    # The hash is of the plan alone: the same without what is printed over it.
    assert main(["clean", "plan", *source, "--entry", entry]) == 0
    assert capsys.readouterr().out.split("plan hash: ", 1)[1].split("\n")[0] == below.split("\n")[0]
    # What was stated is joined when a tree is read, here as anywhere.
    saved = tmp_path / "graph.json"
    saved.write_text(to_json(scan(tree(tmp_path, FOUR))))
    assert main(["clean", "plan", str(saved), "--same-key", str(said), "--entry", "x"]) == 1
    assert "this graph was already made" in capsys.readouterr().err


ROTATE = ["rotate", "plan", "aws-iam-key", "--user", "deploy", "--old-key", "AKIAIOSFODNN7EXAMPLE"]


def test_a_rotation_plan_given_a_graph_says_who_uses_each_store_over_its_hash(tmp_path, capsys):
    saved = tmp_path / "graph.json"
    saved.write_text(to_json(four(tmp_path)))
    # A store is named as the graph names it, or for this recipe by its secret's id alone: one and the same.
    stores = ["--store", "prod/shared/stripe", "--store", "aws-sm:prod/not-in-the-graph"]

    assert main([*ROTATE, *stores]) == 0
    without = capsys.readouterr().out
    assert main([*ROTATE, *stores, "--graph", str(saved)]) == 0
    with_graph = capsys.readouterr().out

    assert "Who uses" not in without and "Not checked, as no --graph was given" in without
    assert "Not checked" not in with_graph
    said = with_graph.split("\n\nWho uses ", 1)[1]
    assert said.startswith(
        f"{STRIPE} (not part of the plan):\n"
        "  Uses it: 1 repository (api)\n"
        "    api\n"
        "      fills  k8s-secret:api/deploy:prod/stripe#key   api/deploy/stripe.yaml:15\n"
    )
    assert (
        "  Possibly also (2): may hold the same key; not joined to this entry, and counted nowhere\n"
        "    env:web:STRIPE_SECRET_KEY   the same name, sent to the same place (provider:stripe); set only in web/.env.example (empty)\n"
        "      read by  file:web/pay.ts   web/pay.ts:3\n"
    ) in said
    # Each store in the order given; and one the graph does not hold is said to be so.
    assert said.count("(not part of the plan):") == 2 and said.endswith(
        "Who uses aws-sm:prod/not-in-the-graph (not part of the plan):\n"
        "  no such entry is in the graph given\n"
        "\n"
        f"plan hash: {without.rsplit('plan hash: ', 1)[1]}"
    )
    # The same plan, and the same hash: what is printed over it is no part of what is approved.
    assert with_graph.split("\n\nWho uses ", 1)[0] == without.rsplit("\n\nNot checked", 1)[0]
    assert main([*ROTATE, *stores, "--graph", str(tmp_path / "no-such-file.json")]) == 1


def test_the_page_holds_who_uses_each_entry_and_lights_what_its_names_are_sent_to(tmp_path):
    document = four(tmp_path)
    held = data(document)["who"]

    assert sorted(held) == [OPENAI, STRIPE]
    assert held[STRIPE] == whouses.who_uses(document, STRIPE)
    assert [item["node"] for item in held[STRIPE]["possibly"]] == [
        "env:web:STRIPE_SECRET_KEY",
        "env:worker:STRIPE_SECRET_KEY",
    ]
    html = page(document)
    for written in (
        "who = DATA.who || {};",
        "  whoUses(id);\n",
        "const destinations = (key) => {",
        'shape.classList.toggle("on", after.has(nodeId) || before.has(nodeId));',
        "const lit = (edgeInSet(edge, afterEdges) || edgeInSet(edge, beforeEdges))",
        'heading("Possibly also (" + found.possibly.length + ")");',
        '"May hold the same key; not joined to this entry, and counted nowhere."',
        "li.deeper { padding-left: 14px; }",
    ):
        assert written in html, written


def test_an_entry_nothing_is_said_of_is_not_held_by_the_page():
    document = {
        "nodes": [node("vault:app/quiet", "vault"), node("vault:app/read", "vault")],
        "edges": [edge("file:app.py", "vault:app/read", "reads", "app.py:3")],
    }

    assert sorted(whouses.every(document)) == ["vault:app/read"]
    assert whouses.render(whouses.who_uses(document, "vault:app/quiet")) == (
        "keylineage who-uses: vault:app/quiet  (vault)\n\nUses it: nothing that was read\n"
    )


def test_two_operations_of_one_provider_are_the_same_place(tmp_path):
    files = {
        "api/app/main.py": API,
        "api/deploy/store.yaml": STORE,
        "api/deploy/openai.yaml": external("openai", "prod/shared/openai"),
        "api/deploy/api.yaml": deployment("api", [("OPENAI_API_KEY", "openai")]),
        # The API calls one operation of the provider, and this job another, with a key nothing binds.
        "jobs/embed.py": WORKER,
    }
    (found,) = whouses.who_uses(scan(tree(tmp_path, files)), OPENAI)["possibly"]

    assert (found["node"], found["why"]) == (
        "env:jobs:OPENAI_API_KEY",
        "the same name, sent to the same place (provider:openai); default key name for openai; nothing read binds it",
    )
    assert [(row["what"], row["node"]) for row in found["rows"]] == [
        ("read by", "file:jobs/embed.py"),
        ("sent to", "operation:openai:embeddings.create"),
    ]


def test_a_name_bound_in_two_places_says_each_once_and_a_workload_whose_code_never_holds_its_name_says_so(
    tmp_path,
):
    files = {
        "worker/worker.py": WORKER,
        "deploy-worker/store.yaml": STORE,
        "deploy-worker/a.yaml": external("openai-a", "prod/shared/openai"),
        "deploy-worker/b.yaml": external("openai-b", "prod/shared/openai"),
        "deploy-worker/one.yaml": deployment("one", [("OPENAI_API_KEY", "openai-a")]),
        "deploy-worker/two.yaml": deployment(
            "two", [("OPENAI_API_KEY", "openai-b"), ("NEVER_NAMED", "openai-b")]
        ),
    }
    text = answer(scan(tree(tmp_path, files), deploys=DEPLOYS), OPENAI)

    assert (
        "    read as  env:worker:OPENAI_API_KEY [one of several: workload:deploy-worker:Deployment/prod/one] (stated: deploys)"
        " [one of several: workload:deploy-worker:Deployment/prod/two]   deploy-worker/one.yaml:16, deploy-worker/two.yaml:16\n"
    ) in text
    assert (
        "    env NEVER_NAMED  workload:deploy-worker:Deployment/prod/two (bound to a name its code never holds)   deploy-worker/two.yaml:21\n"
    ) in text
    assert (
        "    env OPENAI_API_KEY  workload:deploy-worker:Deployment/prod/two   deploy-worker/two.yaml:16\n"
        in text
    )


def test_an_organisations_secret_lists_the_repository_that_stores_its_own_of_that_name(tmp_path):
    # With a probe, as the linker now makes it (item 29): the worker is given the organisation's, the API stores its own.
    probe = org.record(
        [org.repository("acme/api", ["OPENAI_API_KEY"]), org.repository("acme/worker")],
        {"acme": org.listing(org.ORGANISATION)},
    )
    document = scan(org.work(tmp_path), probes=[probe])
    found = whouses.who_uses(document, org.SHARED)

    assert [group["repository"] for group in found["uses"]] == [org.WORKER]
    assert [(item["node"], item["why"]) for item in found["possibly"]] == [
        (
            f"gh-secret:{org.API}:OPENAI_API_KEY",
            "a repository's own secret of this name, which its organisation holds too: a job there may be given this one",
        )
    ]
    said = tmp_path / "same-key.toml"
    said.write_text(f'[other]\n"{org.SHARED}" = ["gh-secret:{org.API}:OPENAI_API_KEY"]\n')
    assert samekey.load(str(said))["reads"][0]["entry"] == org.SHARED


def field_reader_tree(tmp_path: Path) -> dict:
    """A Secret filled from one field of a store entry, read by an app, and the whole entry read by a worker."""
    return scan(
        tree(
            tmp_path,
            {
                "api/store.yaml": STORE,
                "api/all.yaml": external("db", "prod/db")
                .replace("key: prod/db", "key: prod/db\n        property: password")
                .replace("secretKey: key", "secretKey: password")
                + "---\n"
                + deployment("api", [("DB_PASSWORD", "db")]).replace("key: key", "key: password"),
                "api/app.py": 'import os\npw = os.environ["DB_PASSWORD"]\n',
                "api/worker.py": 'import boto3\nboto3.client("secretsmanager").get_secret_value(SecretId="prod/db")\n',
            },
        )
    )


def test_a_whole_entrys_consumers_include_what_reads_one_of_its_fields_without_a_probe(tmp_path):
    document = field_reader_tree(tmp_path)
    whole = "aws-sm:prod/db"
    assert "aws-sm:prod/db#password" in {n["id"] for n in document["nodes"]}
    assert not any(e["kind"] == "in-secret" for e in document["edges"])

    text = answer(document, whole)
    assert "file:api/worker.py" in text
    assert "fills  k8s-secret:" in text
    assert "read by  file:api/app.py" in text


def test_the_page_blast_radius_of_a_whole_entry_includes_what_reads_one_of_its_fields(tmp_path):
    result = _run_ui(
        page(field_reader_tree(tmp_path)),
        r"""
        pick("aws-sm:prod/db");
        findButtons(ELEMENTS.side, "Simulate delete")[0].dispatch("click");
        console.log(JSON.stringify({ state: canvasState() }));
        """,
    )
    hit = {
        n
        for n, classes in result["state"]["nodes"].items()
        if "blast-hit" in classes or "blast-target" in classes
    }
    assert "file:api/worker.py" in hit
    assert "file:api/app.py" in hit
