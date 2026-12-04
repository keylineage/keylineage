"""`keylineage suggest`: the `--deploys` and `--serves` statements the files show, never applied."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from conftest import write_tree

from keylineage.cli import main
from keylineage.suggest import image_name, suggest, text

WORKFLOW = """
name: release
on: push
jobs:
  image:
    runs-on: ubuntu-latest
    steps:
      - uses: docker/metadata-action@v5
        with:
          images: ghcr.io/acme/orders-meta
      - uses: docker/build-push-action@v6
        with:
          push: true
          tags: |
            ghcr.io/acme/orders:latest
            ghcr.io/acme/orders:${{ github.sha }}
            ghcr.io/acme/tagged${{ env.SUFFIX }}
      - run: docker build -t ghcr.io/acme/orders-worker:dev . && docker push ghcr.io/acme/orders-worker:dev
"""

DEPLOYMENT = """
apiVersion: apps/v1
kind: Deployment
metadata: {name: orders, namespace: shop}
spec:
  template:
    metadata:
      labels: {app: orders, tier: api}
    spec:
      initContainers:
        - name: migrate
          image: ghcr.io/acme/orders-worker:1.2
      containers:
        - name: api
          image: ghcr.io/acme/orders:1.2@sha256:0123456789abcdef
        - name: cache
          image: redis:7
        - name: templated
          image: "{{ .Values.image }}"
---
apiVersion: v1
kind: Service
metadata: {name: orders, namespace: shop}
spec:
  selector: {app: orders}
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: {name: orders, namespace: shop}
spec:
  rules:
    - host: Orders.Acme.com
      http:
        paths:
          - path: /v1/
            backend: {service: {name: orders}}
          - path: /legacy(/|$)(.*)
            backend: {service: {name: orders}}
          - path: /other
            backend: {service: {name: nothing-selects-me}}
          - path: /bare
            backend: {service: {name: bare}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: billing, namespace: shop}
spec:
  template:
    metadata:
      labels: {app: billing}
    spec:
      containers:
        - name: billing
          image: ghcr.io/acme/billing:1
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: elsewhere, namespace: other}
spec:
  template:
    metadata:
      labels: {app: orders}
    spec:
      containers:
        - name: elsewhere
          image: ghcr.io/acme/billing-other:1
---
apiVersion: v1
kind: Service
metadata: {name: bare, namespace: shop}
spec: {}
"""

OPENAPI = """
openapi: 3.0.0
servers:
  - url: https://api.acme.com/orders/
  - url: https://{region}.acme.com
"""

SWAGGER = '{"swagger": "2.0", "host": "legacy.acme.com", "basePath": "/v0"}'


@pytest.fixture
def estate(tmp_path):
    return write_tree(
        tmp_path / "work",
        {
            "orders/.git/HEAD": "",
            "orders/.github/workflows/release.yml": WORKFLOW,
            "orders/openapi.yaml": OPENAPI,
            "orders/docs/swagger.json": SWAGGER,
            "orders/scripts/ship.sh": "docker buildx build --push --tag ghcr.io/acme/orders-cli:$TAG .\ndocker push $IMAGE\n",
            "orders/.github/workflows/reusable.yml": (
                "on: push\njobs:\n  image:\n    uses: docker/github-builder/.github/workflows/build.yml@v1.20.0\n"
                "    with:\n      output: image\n      meta-images: |\n        ghcr.io/acme/orders-api\n"
            ),
            "gitops/apps/api/deploy.yaml": DEPLOYMENT.replace(
                "ghcr.io/acme/orders:1.2", "ghcr.io/acme/orders-api:3"
            ),
            "orders/README.md": "docker push ghcr.io/acme/not-read-in-markdown\n",
            "orders/docs/swagger-v2.json": '{"swagger": "2.0", "host": "templated.acme.com", "basePath": "/v{version}"}',
            "billing/.git/HEAD": "",
            "billing/Makefile": "image:\n\tdocker build -t ghcr.io/acme/billing:dev .\n\tdocker push ghcr.io/acme/billing-other:dev\n",
            "billing/scripts/templated.sh": "docker push ghcr.io/acme/$NAME:1\n",
            "gitops/apps/meta/deploy.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: m}\nspec:\n  template:\n    spec:\n      containers:\n        - {name: m, image: ghcr.io/acme/orders-meta:1}\n        - {name: n, image: ghcr.io/acme/name:1}\n        - {name: t, image: ghcr.io/acme/tagged:1}\n",
            "gitops/apps/orders/selectorless.yaml": "apiVersion: v1\nkind: Service\nmetadata: {name: bare}\nspec: {}\n",
            "gitops/apps/db/compose.yaml": "services:\n  db:\n    build: .\n",
            "gitops/.git/HEAD": "",
            "gitops/apps/orders/deploy.yaml": DEPLOYMENT,
            "gitops/apps/web/compose.yaml": "services:\n  web:\n    image: ghcr.io/acme/orders:2\n",
        },
    )


def test_an_image_built_in_one_repository_and_run_from_another_suggests_deploys(estate):
    (Path(estate) / "gitops/apps/orders/latin1.yaml").write_bytes(
        b"image: caf\xe9\n"
    )  # not UTF-8: not read
    found = suggest(estate)

    assert [item["statement"] for item in found["deploys"]] == [
        "gitops/apps/api=billing",
        "gitops/apps/api=orders",
        "gitops/apps/meta=orders",  # metadata-action's images: only orders-meta, not name or tagged
        "gitops/apps/orders=billing",  # built by billing's Makefile
        "gitops/apps/orders=orders",
        "gitops/apps/web=orders",
    ]
    meta = {item["statement"]: item["because"] for item in found["deploys"]}[
        "gitops/apps/meta=orders"
    ]
    assert [why for why in meta if "builds" in why] == [
        "orders/.github/workflows/release.yml:7 builds ghcr.io/acme/orders-meta"
    ]
    by = {item["statement"]: item["because"] for item in found["deploys"]}
    assert (
        "orders/.github/workflows/reusable.yml:4 builds ghcr.io/acme/orders-api"
        in by["gitops/apps/api=orders"]
    )
    because = by["gitops/apps/orders=orders"]
    assert "gitops/apps/orders/deploy.yaml:14 runs ghcr.io/acme/orders" in because
    assert "orders/.github/workflows/release.yml:10 builds ghcr.io/acme/orders" in because
    assert "gitops/apps/orders/deploy.yaml:11 runs ghcr.io/acme/orders-worker" in because
    assert "orders/.github/workflows/release.yml:17 builds ghcr.io/acme/orders-worker" in because


def test_an_api_s_own_document_and_an_ingress_suggest_serves(estate):
    found = suggest(estate)

    # Only the pods the Service selects, in its namespace: billing's are not orders', and a Service
    # with no selector selects nothing.
    assert [item["statement"] for item in found["serves"]] == [
        "api.acme.com/orders=orders",
        "legacy.acme.com/v0=orders",
        "orders.acme.com/v1=orders",
    ]
    ingress = found["serves"][2]["because"]
    assert any(
        "sends orders.acme.com/v1 to Service orders, whose pods run ghcr.io/acme/orders" in why
        for why in ingress
    )


def test_one_repository_suggests_nothing_of_itself_and_the_text_says_so(tmp_path):
    root = write_tree(
        tmp_path / "one",
        {".github/workflows/r.yml": WORKFLOW, "deploy.yaml": DEPLOYMENT},
    )
    found = suggest(root)

    assert found["deploys"] == []
    assert "none:" in text({"deploys": [], "serves": []})
    assert "--serves orders.acme.com/v1=." in text(found)


@pytest.mark.parametrize(
    ("ref", "name"),
    [
        ("redis", "docker.io/library/redis"),
        ("redis:7", "docker.io/library/redis"),
        ("bitnami/redis:7", "docker.io/bitnami/redis"),
        ("localhost/app:1", "localhost/app"),
        ("registry.local:5000/team/app:1", "registry.local:5000/team/app"),
        ("ghcr.io/Acme/App@sha256:abc", "ghcr.io/acme/app"),
        ("{{ .Values.image }}", ""),
        ("", ""),
    ],
)
def test_an_image_is_named_without_its_tag_or_digest(ref, name):
    assert image_name(ref) == name


def test_the_command_writes_text_or_json(estate, tmp_path, capsys):
    assert main(["suggest", estate]) == 0
    out = capsys.readouterr().out
    assert out.startswith("Statements the files suggest. None is applied")
    assert "  --deploys gitops/apps/orders=orders\n" in out

    assert main(["suggest", estate, "--json", "-"]) == 0
    assert json.loads(capsys.readouterr().out)["$keylineage"] == "suggestions"

    saved = tmp_path / "s.json"
    assert main(["suggest", estate, "--json", str(saved)]) == 0
    assert json.loads(saved.read_text())["deploys"]
    assert main(["suggest", str(saved)]) == 1
    assert "is not a directory" in capsys.readouterr().err
