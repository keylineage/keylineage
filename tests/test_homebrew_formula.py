"""The Homebrew formula is written from the release's sdist and the locked dependencies."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import tomllib
import urllib.error
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("homebrew", ROOT / "scripts/homebrew_formula.py")
homebrew = importlib.util.module_from_spec(spec)
spec.loader.exec_module(homebrew)


def test_a_local_sdist_gives_a_formula_with_every_runtime_dependency(tmp_path: Path):
    sdist = tmp_path / "keylineage-9.9.9.tar.gz"
    sdist.write_bytes(b"not a real archive")
    out = tmp_path / "keylineage.rb"
    homebrew.main(["--sdist", str(sdist), "--out", str(out)])
    text = out.read_text(encoding="utf-8")
    assert f'url "{sdist.as_uri()}"' in text
    assert f'sha256 "{hashlib.sha256(sdist.read_bytes()).hexdigest()}"' in text
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    wanted = {d.split(">")[0] for d in project["dependencies"]}
    named = {line.split('"')[1] for line in text.splitlines() if "resource " in line}
    assert wanted <= named
    assert "pytest" not in named  # development tools are not installed
    # The grammars whose PyPI sdist does not compile are taken from their tagged source.
    for grammar in ("cpp", "java", "rust", "typescript"):
        assert f"github.com/tree-sitter/tree-sitter-{grammar}/archive/refs/tags/v" in text


def test_every_tagged_source_is_for_the_version_the_lock_holds():
    # A grammar bumped in uv.lock drops its entry here, and then Homebrew would get the PyPI sdist:
    # whoever bumps it checks that the new sdist compiles, or pins the new tag.
    lock = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))
    locked = {(p["name"], p.get("version")) for p in lock["package"]}
    assert set(homebrew.TAGGED) <= locked


def test_the_published_sdist_is_asked_for_by_this_version(monkeypatch, capsys):
    asked = []

    def reply(address, timeout):
        asked.append(address)
        if len(asked) == 1:
            raise urllib.error.HTTPError(address, 404, "not yet", {}, None)
        files = [
            {"packagetype": "bdist_wheel", "url": "https://x/w.whl", "digests": {"sha256": "w"}},
            {"packagetype": "sdist", "url": "https://x/s.tar.gz", "digests": {"sha256": "s"}},
        ]
        return io.BytesIO(json.dumps({"urls": files}).encode())

    monkeypatch.setattr(homebrew.urllib.request, "urlopen", reply)
    monkeypatch.setattr(homebrew.time, "sleep", lambda seconds: None)
    homebrew.main(["--wait", "60"])
    text = capsys.readouterr().out
    assert 'url "https://x/s.tar.gz"\n  sha256 "s"' in text
    assert asked == [f"https://pypi.org/pypi/keylineage/{homebrew.version()}/json"] * 2


def test_a_release_pypi_does_not_list_is_refused(monkeypatch):
    def reply(address, timeout):
        raise urllib.error.HTTPError(address, 404, "no", {}, None)

    monkeypatch.setattr(homebrew.urllib.request, "urlopen", reply)
    with pytest.raises(SystemExit, match="no source distribution on PyPI"):
        homebrew.main([])
