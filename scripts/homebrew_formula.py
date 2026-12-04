"""Write the Homebrew formula for a release of keylineage.

The formula installs the release's source distribution into its own virtual environment, with each
runtime dependency pinned to the version and hash in ``uv.lock``. By default the release is looked up
on PyPI; ``--sdist FILE`` writes a formula for a local build instead, to try it before publishing.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
import tomllib
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PYTHON = "python@3.15"
# Grammars whose PyPI sdist leaves out the headers their parser includes, so it does not compile.
# Each is built from its tagged source instead: (version in uv.lock) -> sha256 of the tag's archive.
TAGGED = {
    (
        "tree-sitter-cpp",
        "0.23.4",
    ): "7a2c55afe3028f4105f25762ea58cc16537d1f5a1dcd9cca90410b3cd5d46051",
    (
        "tree-sitter-java",
        "0.23.5",
    ): "cb199e0faae4b2c08425f88cbb51c1a9319612e7b96315a174a624db9bf3d9f0",
    (
        "tree-sitter-rust",
        "0.24.2",
    ): "061e90a539a55a6aa65dceb0ad6425c50ab1a6e3e6d4ba430e2795ed4550f10e",
    (
        "tree-sitter-typescript",
        "0.23.2",
    ): "2c4ce711ae8d1218a3b2f899189298159d672870b5b34dff5d937bed2f3e8983",
}
ARCHIVE = "https://github.com/tree-sitter/{name}/archive/refs/tags/v{version}.tar.gz"


def version() -> str:
    text = (ROOT / "src/keylineage/__init__.py").read_text(encoding="utf-8")
    return re.search(r'^__version__ = "([^"]+)"$', text, re.M).group(1)


def resources(lock: dict) -> list[tuple[str, str, str]]:
    """Every runtime dependency as (name, sdist URL, sha256), by name."""
    packages = {p["name"]: p for p in lock["package"]}
    seen: set[str] = set()
    todo = [d["name"] for d in packages["keylineage"]["dependencies"]]
    while todo:
        name = todo.pop()
        if name not in seen:
            seen.add(name)
            todo += [d["name"] for d in packages[name].get("dependencies", [])]
    out = []
    for name in sorted(seen):
        release = packages[name]["version"]
        if digest := TAGGED.get((name, release)):
            out.append((name, ARCHIVE.format(name=name, version=release), digest))
            continue
        sdist = packages[name].get("sdist")
        if sdist is None:
            sys.exit(f"{name} has no source distribution in uv.lock: Homebrew builds from source")
        out.append((name, sdist["url"], sdist["hash"].removeprefix("sha256:")))
    return out


def formula(url: str, sha256: str, deps: list[tuple[str, str, str]]) -> str:
    blocks = "".join(
        f'  resource "{name}" do\n    url "{source}"\n    sha256 "{digest}"\n  end\n\n'
        for name, source, digest in deps
    )
    return f'''class Keylineage < Formula
  include Language::Python::Virtualenv

  desc "Map where secrets are referenced and stored, without reading their values"
  homepage "https://github.com/keylineage/keylineage"
  url "{url}"
  sha256 "{sha256}"
  license "Apache-2.0"

  depends_on "libyaml"
  depends_on "{PYTHON}"

{blocks}  def install
    virtualenv_install_with_resources
  end

  test do
    assert_match version.to_s, shell_output("#{{bin}}/keylineage --version")
    (testpath/"app.py").write("import os\\nos.environ['OPENAI_API_KEY']\\n")
    assert_match "OPENAI_API_KEY", shell_output("#{{bin}}/keylineage audit #{{testpath}}")
  end
end
'''


def published(release: str, wait: int) -> tuple[str, str]:
    """The URL and sha256 of the release's sdist on PyPI, asking again for ``wait`` seconds."""
    address = f"https://pypi.org/pypi/keylineage/{release}/json"
    until = time.monotonic() + wait
    while True:
        try:
            with urllib.request.urlopen(address, timeout=30) as reply:
                for file in json.load(reply)["urls"]:
                    if file["packagetype"] == "sdist":
                        return file["url"], file["digests"]["sha256"]
        except urllib.error.HTTPError as error:
            if error.code != 404:
                raise
        if time.monotonic() >= until:
            sys.exit(f"keylineage {release} has no source distribution on PyPI")
        time.sleep(10)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--sdist", type=Path, help="a local source distribution, in place of PyPI")
    parser.add_argument("--wait", type=int, default=0, help="seconds to wait for PyPI to list it")
    parser.add_argument("--out", type=Path, help="the file to write (default: standard output)")
    args = parser.parse_args(argv)
    if args.sdist:
        url = args.sdist.resolve().as_uri()
        sha256 = hashlib.sha256(args.sdist.read_bytes()).hexdigest()
    else:
        url, sha256 = published(version(), args.wait)
    lock = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))
    text = formula(url, sha256, resources(lock))
    if args.out:
        args.out.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


if __name__ == "__main__":
    main()
