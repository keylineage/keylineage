"""Statements the files suggest, each with its evidence: `--deploys` and `--serves`, never applied.

keylineage joins nothing across repositories by name. What joins them is a statement the operator
gives: `--deploys DIR=REPOSITORY` (a directory of deployment files deploys that repository's code)
and `--serves HOST[/BASE]=REPOSITORY` (that repository serves the API at that host). Typing each
is the cost; the files often show both, and this lists what they show, for a person to check and
give. A suggestion is printed with the lines it rests on, on both sides, and is applied nowhere.

What is read, from the tree only:

- **An image built, and by which repository.** A GitHub Actions step `uses: docker/build-push-action`
  with `tags`, or `docker/metadata-action` with `images`; a job that calls Docker's reusable
  `docker/github-builder/.github/workflows/build.yml` with `meta-images` (v1.20.0: "List of images
  to use as base name for tags"); and in a workflow's `run:`, a shell script
  or a Makefile, `docker build`/`docker buildx build` with `-t`/`--tag`, and `docker push`.
- **An image run, and from which directory.** A Kubernetes workload's `containers` and
  `initContainers`, and a Compose service's `image`.
- **`--deploys`**: where an image a directory runs is built by another repository of the tree.
- **`--serves`**: an OpenAPI document's `servers[].url` (or Swagger 2's `host` and `basePath`),
  served by the repository it is in; and an Ingress rule's host and path, followed through the
  Service it names (its `selector`) to the workloads whose labels it selects, and their images to
  the repository that builds them.

An image is compared without its tag or digest, and Docker Hub's short names are written out
(`redis` is `docker.io/library/redis`). Anything templated (`${...}`, `{{ ... }}`, `$VAR`) is
passed over: it suggests nothing.
"""

from __future__ import annotations

import json
import posixpath
import re
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

import yaml

from .lines import LineIndex
from .model import MARKER_KEY, bounded
from .readers.k8s import POD_SPEC, child, compose, dig, entries, items, scalar
from .walk import Root, is_compose, is_shell, is_yaml, read_text, repository_of, walk_roots

_SHELL_BUILD = re.compile(
    r"\b(?:docker|podman)\s+(?:buildx\s+)?build\b[^\n]*?\s(?:-t|--tag)[ =](?P<image>[^\s'\";|&]+)"
)
_SHELL_PUSH = re.compile(
    r"\b(?:docker|podman)\s+push\s+(?:--\S+\s+)*(?P<image>[^\s'\";|&-][^\s'\";|&]*)"
)
_IMAGE = re.compile(r"[a-z0-9][a-z0-9._-]*(?::[0-9]+)?(?:/[a-z0-9][a-z0-9._-]*)*")
_URL = re.compile(r"https?://(?P<host>[A-Za-z0-9.-]+(?::[0-9]{1,5})?)(?P<path>/[A-Za-z0-9._~/-]*)?")
_OPENAPI = re.compile(
    r"(?:openapi|swagger)(?:[._-][A-Za-z0-9._-]*)?\.(?:ya?ml|json)", re.IGNORECASE
)
_PLAIN_PATH = re.compile(r"/[A-Za-z0-9._~/-]*")


@dataclass
class _Found:
    """What the tree shows: images built and run, OpenAPI servers, and Ingress rules."""

    built: dict[str, list[tuple[str, str, int]]] = field(default_factory=lambda: defaultdict(list))
    run: list[tuple[str, str, str, int, str, dict[str, str]]] = field(default_factory=list)
    servers: list[tuple[str, str, str, int]] = field(default_factory=list)
    ingresses: list[tuple[str, str, str, int, str, str]] = field(default_factory=list)
    services: dict[tuple[str, str, str], dict[str, str]] = field(default_factory=dict)


def image_name(ref: str) -> str:
    """An image without its tag or digest, with Docker Hub's short names written out; empty if templated.

    Args:
        ref: An image reference, as a file writes it.

    Returns:
        The image without its tag or digest, with Docker Hub's short names written out; empty when it is templated.
    """
    ref = ref.strip().split("@", 1)[0]
    last = ref.rsplit("/", 1)
    if ":" in last[-1]:
        ref = ref[: len(ref) - len(last[-1])] + last[-1].split(":", 1)[0]
    ref = ref.lower()
    if not _IMAGE.fullmatch(ref):
        return ""
    first = ref.split("/", 1)[0]
    if "/" not in ref:
        return f"docker.io/library/{ref}"
    if "." not in first and ":" not in first and first != "localhost":
        return f"docker.io/{ref}"
    return ref


def suggest(root: str | Sequence[Root], exclude: Sequence[str] = ()) -> dict[str, Any]:
    """The statements the tree suggests, each with the lines it rests on; applied to nothing.

    Args:
        root: The directory to read, or several roots read as one tree, each under its `as`, as
            `scan` reads a workspace's (`walk.Root`): what it suggests names repositories as the
            graph does.
        exclude: Path globs to leave out.

    Returns:
        The suggested statements, each with the lines it rests on.
    """
    roots = [Root(root)] if isinstance(root, str) else list(root)
    files, _, repositories, where = walk_roots(roots, exclude)
    found = _Found()
    for rel in files:
        name = posixpath.basename(rel)
        wanted = is_yaml(rel) or is_shell(rel) or name == "Makefile" or rel.endswith(".json")
        if not wanted:
            continue
        base, inner = where[rel]
        text = read_text(base, rel, inner)
        if not isinstance(text, str):
            continue
        repository = repository_of(rel, repositories)
        index = LineIndex(text)
        if is_shell(rel) or name == "Makefile" or "/.github/workflows/" in f"/{rel}":
            _shell_builds(rel, text, repository, index, found)
        if _OPENAPI.fullmatch(name):
            _openapi(rel, text, repository, index, found)
        if is_yaml(rel):
            _yaml(rel, text, repository, index, found)
    return _statements(found)


def _shell_builds(rel: str, text: str, repository: str, index: LineIndex, found: _Found) -> None:
    for pattern in (_SHELL_BUILD, _SHELL_PUSH):
        for match in pattern.finditer(text):
            image = image_name(match["image"]) if "$" not in match["image"].split(":")[0] else ""
            if image:
                found.built[image].append((repository, rel, index.line_of(match.start())))


def _openapi(rel: str, text: str, repository: str, index: LineIndex, found: _Found) -> None:
    documents, _ = compose(text)
    for document in documents:
        for server in items(child(document, "servers")):
            url = child(server, "url")
            match = _URL.fullmatch(scalar(url))
            if url is not None and match is not None:
                base = (match["path"] or "").rstrip("/")
                found.servers.append(
                    (
                        f"{match['host'].lower()}{base}",
                        repository,
                        rel,
                        index.line_of(url.start_mark.index),
                    )
                )
        host = child(document, "host")
        swagger = scalar(child(document, "swagger")).startswith("2")
        if swagger and host is not None and _URL.fullmatch(f"https://{scalar(host)}"):
            base = scalar(child(document, "basePath")).rstrip("/")
            if not base or _PLAIN_PATH.fullmatch(base):
                at = index.line_of(host.start_mark.index)
                found.servers.append((f"{scalar(host).lower()}{base}", repository, rel, at))


def _yaml(rel: str, text: str, repository: str, index: LineIndex, found: _Found) -> None:
    documents, _ = compose(text)
    for document in documents:
        for step in _workflow_steps(document):
            uses = scalar(child(step, "uses"))
            with_ = child(step, "with")
            names = (
                scalar(child(with_, "tags"))
                if uses.startswith("docker/build-push-action@")
                else scalar(child(with_, "images"))
                if uses.startswith("docker/metadata-action@")
                else scalar(child(with_, "meta-images"))
                if uses.startswith("docker/github-builder/.github/workflows/build.yml@")
                else ""
            )
            for ref in re.split(r"[\s,]+", names):
                image = image_name(ref) if ref and "$" not in ref and "{" not in ref else ""
                if image:
                    found.built[image].append(
                        (repository, rel, index.line_of(step.start_mark.index))
                    )
        kind = scalar(child(document, "kind"))
        namespace = scalar(dig(document, "metadata", "namespace")) or "_"
        directory = posixpath.dirname(rel) or "."
        if kind in POD_SPEC:
            spec = dig(document, *POD_SPEC[kind])
            template = dig(document, *POD_SPEC[kind][:-1]) if len(POD_SPEC[kind]) > 1 else document
            labels = {
                key: scalar(value) for key, _, value in entries(dig(template, "metadata", "labels"))
            }
            for group in ("initContainers", "containers"):
                for container in items(child(spec, group)):
                    image_node = child(container, "image")
                    if image_node is not None and image_name(scalar(image_node)):
                        at = index.line_of(image_node.start_mark.index)
                        found.run.append(
                            (
                                image_name(scalar(image_node)),
                                directory,
                                rel,
                                at,
                                f"{repository}\0{namespace}",
                                labels,
                            )
                        )
        elif kind == "Service" and scalar(child(document, "apiVersion")) == "v1":
            selector = {
                key: scalar(value) for key, _, value in entries(dig(document, "spec", "selector"))
            }
            # A Service with no selector selects nothing: said where an Ingress names it.
            name = scalar(dig(document, "metadata", "name"))
            found.services[(repository, namespace, name)] = selector
        elif kind == "Ingress" and scalar(child(document, "apiVersion")).startswith(
            "networking.k8s.io/"
        ):
            for rule in items(dig(document, "spec", "rules")):
                host = scalar(child(rule, "host")).lower()
                for path in items(dig(rule, "http", "paths")):
                    written = scalar(child(path, "path")).rstrip("/")
                    service = scalar(dig(path, "backend", "service", "name"))
                    if (
                        _URL.fullmatch(f"https://{host}")
                        and service
                        and (not written or _PLAIN_PATH.fullmatch(written))
                    ):
                        found.ingresses.append(
                            (
                                f"{host}{written}",
                                repository,
                                rel,
                                index.line_of(path.start_mark.index),
                                namespace,
                                service,
                            )
                        )
        if is_compose(rel):
            for _, _, service_node in entries(child(document, "services")):
                image_node = child(service_node, "image")
                if image_node is not None and image_name(scalar(image_node)):
                    at = index.line_of(image_node.start_mark.index)
                    found.run.append(
                        (image_name(scalar(image_node)), directory, rel, at, f"{repository}\0_", {})
                    )


def _workflow_steps(document: yaml.Node) -> list[yaml.Node]:
    """Each step of each job, and each job that calls a reusable workflow: both say `uses` and `with`."""
    jobs = [job for _, _, job in entries(child(document, "jobs"))]
    return [step for job in jobs for step in items(child(job, "steps"))] + [
        job for job in jobs if child(job, "uses") is not None
    ]


def _statements(found: _Found) -> dict[str, Any]:
    deploys: dict[tuple[str, str], list[str]] = defaultdict(list)
    for image, directory, run_in, line, where, _ in found.run:
        running = where.split("\0", 1)[0]
        for builder, rel, at in found.built.get(image, []):
            if builder != running:
                deploys[(directory, builder)] += [
                    f"{run_in}:{line} runs {image}",
                    f"{rel}:{at} builds {image}",
                ]
    serves: dict[tuple[str, str], list[str]] = defaultdict(list)
    for address, repository, rel, line in found.servers:
        serves[(address, repository)].append(f"{rel}:{line} says it is served at {address}")
    for address, repository, rel, line, namespace, service in found.ingresses:
        selector = found.services.get((repository, namespace, service))
        if not selector:
            continue
        for image, _, _, _, where, labels in found.run:
            if where != f"{repository}\0{namespace}" or not all(
                labels.get(k) == v for k, v in selector.items()
            ):
                continue
            for builder, built_in, at in found.built.get(image, []):
                serves[(address, builder)] += [
                    f"{rel}:{line} sends {address} to Service {service}, whose pods run {image}",
                    f"{built_in}:{at} builds {image}",
                ]
    return {
        MARKER_KEY: "suggestions",
        "deploys": [
            {"statement": f"{directory}={code}", "because": sorted(set(why))}
            for (directory, code), why in sorted(deploys.items())
        ],
        "serves": [
            {"statement": f"{address}={code}", "because": sorted(set(why))}
            for (address, code), why in sorted(serves.items())
        ],
    }


def text(document: dict[str, Any]) -> str:
    """The suggestions as lines to read, each with what it rests on.

    Args:
        document: The suggestions, from `suggest`.

    Returns:
        The suggestions as text, each with what it rests on.
    """
    lines = [
        "Statements the files suggest. None is applied: check each, and give the ones that hold."
    ]
    for flag in ("deploys", "serves"):
        for item in document[flag]:
            lines.append(f"  --{flag} {bounded(item['statement'])}")
            lines += [f"      {bounded(why)}" for why in item["because"]]
    if len(lines) == 1:
        lines.append(
            "  none: no image run here is built by another repository, and no API says where it is served"
        )
    return "\n".join(lines) + "\n"


def to_json(document: dict[str, Any]) -> str:
    """The suggestions as canonical JSON.

    Args:
        document: The suggestions, from `suggest`.

    Returns:
        The suggestions as canonical JSON text.
    """
    return json.dumps(document, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
