"""Tests for `.keylineage-ignore.toml` baseline/suppression files across audit, SARIF, and pr-check."""

from __future__ import annotations

import json
import subprocess
from datetime import date
from pathlib import Path

import pytest

from keylineage import audit, diff, ignore, prcheck, sarif, scan
from keylineage.cli import main
from keylineage.model import MARKER_KEY, SCHEMA


def test_known_kinds_stay_in_sync_with_audit():
    audit_kinds = {
        kind for group in (audit.BROKEN, audit.DEAD, audit.NOT_KNOWN) for kind, *_ in group
    } | {"only-dead", "organisation-only-dead", "config-in-secrets"}
    assert audit_kinds == ignore.KNOWN_KINDS


def test_ignore_file_validation_and_error_cases(tmp_path: Path):
    def write(name: str, text: str | bytes) -> str:
        p = tmp_path / name
        if isinstance(text, bytes):
            p.write_bytes(text)
        else:
            p.write_text(text, encoding="utf-8")
        return str(p)

    # Size cap
    with pytest.raises(ValueError, match="larger than an ignore file"):
        ignore.load(write("huge.toml", b"a" * (ignore.MAX_BYTES + 1)))

    # Bad UTF-8 / bad TOML
    with pytest.raises(ValueError, match="is not TOML"):
        ignore.load(write("badutf8.toml", b"\xff\xfe"))
    with pytest.raises(ValueError, match="is not TOML"):
        ignore.load(write("bad.toml", "keylineage = ["))

    # Marker and version
    with pytest.raises(ValueError, match='keylineage = "ignore"'):
        ignore.load(write("nomarker.toml", "version = 1\n"))
    with pytest.raises(ValueError, match="version"):
        ignore.load(write("badver.toml", 'keylineage = "ignore"\nversion = 2\n'))

    # Unknown top key
    with pytest.raises(ValueError, match="is not a key of an ignore file"):
        ignore.load(write("extra.toml", 'keylineage = "ignore"\nversion = 1\nbogus = true\n'))

    # Bad suppress type / too many rules / non-dict rule / unknown rule key
    with pytest.raises(ValueError, match="at most"):
        ignore.load(
            write("notlist.toml", 'keylineage = "ignore"\nversion = 1\nsuppress = "nope"\n')
        )
    with pytest.raises(ValueError, match="must be a \\[\\[suppress\\]\\] table"):
        ignore.load(write("notdict.toml", 'keylineage = "ignore"\nversion = 1\nsuppress = ["x"]\n'))
    with pytest.raises(ValueError, match="is not a key of a rule"):
        ignore.load(
            write(
                "extra_rule.toml",
                'keylineage = "ignore"\nversion = 1\n[[suppress]]\nkind = "no-binding-read"\nreason = "ok"\nfoo = "bar"\n',
            )
        )

    # Unknown kind, missing reason, invalid reason type, control char, bad expiry, blanket wildcard
    with pytest.raises(ValueError, match="not a known finding kind"):
        ignore.load(
            write(
                "badkind.toml",
                'keylineage = "ignore"\nversion = 1\n[[suppress]]\nkind = "made-up"\nreason = "ok"\n',
            )
        )
    with pytest.raises(ValueError, match="is required"):
        ignore.load(
            write(
                "noreason.toml",
                'keylineage = "ignore"\nversion = 1\n[[suppress]]\nkind = "no-binding-read"\n',
            )
        )
    with pytest.raises(ValueError, match="must be text"):
        ignore.load(
            write(
                "emptyreason.toml",
                'keylineage = "ignore"\nversion = 1\n[[suppress]]\nkind = "no-binding-read"\nreason = ""\n',
            )
        )
    with pytest.raises(ValueError, match="control, invisible or format character"):
        ignore.load(
            write(
                "bidi.toml",
                'keylineage = "ignore"\nversion = 1\n[[suppress]]\nkind = "no-binding-read"\nreason = "hi \u202e world"\n',
            )
        )
    with pytest.raises(ValueError, match="YYYY-MM-DD"):
        ignore.load(
            write(
                "baddate.toml",
                'keylineage = "ignore"\nversion = 1\n[[suppress]]\nkind = "no-binding-read"\nreason = "ok"\nexpires = "2026/01/01"\n',
            )
        )
    with pytest.raises(ValueError, match="valid calendar date"):
        ignore.load(
            write(
                "badcal.toml",
                'keylineage = "ignore"\nversion = 1\n[[suppress]]\nkind = "no-binding-read"\nreason = "ok"\nexpires = "2026-02-30"\n',
            )
        )
    with pytest.raises(ValueError, match="blanket rule"):
        ignore.load(
            write(
                "blanket.toml",
                'keylineage = "ignore"\nversion = 1\n[[suppress]]\nkind = "*"\nreason = "silence all"\n',
            )
        )


def test_discover_and_rule_matching_and_expiry(tmp_path: Path):
    assert ignore.discover("") == ""
    assert ignore.discover(str(tmp_path / "missing")) == ""
    assert ignore.discover(str(tmp_path)) == ""

    # Symlinked .keylineage-ignore.toml is never auto-discovered
    real = tmp_path / "outside.toml"
    real.write_text('keylineage = "ignore"\nversion = 1\n', encoding="utf-8")
    link = tmp_path / ignore.DEFAULT_NAME
    link.symlink_to(real)
    assert ignore.discover(str(tmp_path)) == ""
    link.unlink()

    # Regular file IS auto-discovered
    ig_path = tmp_path / ignore.DEFAULT_NAME
    ig_path.write_text(
        """
keylineage = "ignore"
version = 1

[[suppress]]
kind = "no-binding-read"
node = "env:.:SMOKE_*"
name = ""
repository = "."
path = "ci/**"
reason = "CI smoke settings"
expires = "2026-12-31"
owner = "platform"

[[suppress]]
kind = "not-in-store"
node = "aws-sm:legacy/*"
reason = "Expired legacy exemption"
expires = "2026-01-01"

[[suppress]]
kind = "bound-not-named"
node = "aws-sm:prod/db"
name = "OLD_VAR"
reason = "Unused rule test"
""",
        encoding="utf-8",
    )
    # Wait: empty name="" is rejected because _text requires len > 0 when present; verify!
    with pytest.raises(ValueError, match="must be text"):
        ignore.load(str(ig_path))

    ig_path.write_text(
        """
keylineage = "ignore"
version = 1

[[suppress]]
kind = "no-binding-read"
node = "env:.:SMOKE_*"
repository = "."
path = "ci/*.sh"
reason = "CI smoke settings"
expires = "2026-12-31"
owner = "platform"

[[suppress]]
kind = "not-in-store"
node = "aws-sm:legacy/*"
reason = "Expired legacy exemption"
expires = "2026-01-01"

[[suppress]]
kind = "bound-not-named"
node = "aws-sm:prod/db"
name = "OLD_VAR"
reason = "Matched only when name matches"
""",
        encoding="utf-8",
    )
    assert ignore.discover(str(tmp_path)) == str(ig_path)
    loaded = ignore.load(str(ig_path))
    assert len(loaded.rules) == 3

    findings_list = [
        {
            "kind": "no-binding-read",
            "node": "env:.:SMOKE_TIMEOUT",
            "name": "",
            "repository": ".",
            "places": [{"file": "ci/smoke.sh#rendered:0123456789ab", "line": 4}],
        },
        {
            "kind": "no-binding-read",
            "node": "env:.:SMOKE_OTHER",
            "name": "",
            "repository": "other-repo",
            "places": [{"file": "ci/smoke.sh", "line": 4}],
        },
        {
            "kind": "no-binding-read",
            "node": "env:.:SMOKE_APP",
            "name": "",
            "repository": ".",
            "places": [{"file": "app/main.py", "line": 2}],
        },
        {
            "kind": "no-binding-read",
            "node": "env:.:SMOKE_BAD_PLACES",
            "name": "",
            "repository": ".",
            "places": "not-a-list",
        },
        {
            "kind": "no-binding-read",
            "node": "env:.:SMOKE_EMPTY_PLACES",
            "name": "",
            "repository": ".",
            "places": ["bad-place", {"file": ""}],
        },
        {
            "kind": "not-in-store",
            "node": "aws-sm:legacy/old",
            "name": "",
            "repository": ".",
            "places": [],
        },
        {
            "kind": "bound-not-named",
            "node": "aws-sm:prod/db",
            "name": "OTHER_VAR",
            "repository": ".",
            "places": [],
        },
    ]

    # None ignore_file returns everything active
    ev_none = ignore.apply(findings_list, None)
    assert len(ev_none.active) == len(findings_list) and ev_none.suppressed == []

    # On 2026-06-01: rule 1 suppresses SMOKE_TIMEOUT; rule 2 is expired; rule 3 doesn't match OTHER_VAR
    ev = ignore.apply(findings_list, loaded, as_of=date(2026, 6, 1))
    assert len(ev.suppressed) == 1
    assert ev.suppressed[0]["node"] == "env:.:SMOKE_TIMEOUT"
    assert ev.suppressed[0]["suppression"]["reason"] == "CI smoke settings"
    assert ev.suppressed[0]["suppression"]["owner"] == "platform"
    assert len(ev.expired_rules) == 1
    assert ev.expired_rules[0].node == "aws-sm:legacy/*"
    assert len(ev.unmatched_rules) == 1
    assert ev.unmatched_rules[0].name == "OLD_VAR"


def test_render_baseline_roundtrip_and_audit_cli_integration(tmp_path: Path, capsys):
    tree = tmp_path / "repo"
    tree.mkdir()
    (tree / "app.py").write_text(
        "import os\nos.environ['OPENAI_API_KEY']\nos.environ['PLAIN_OPT']\n", encoding="utf-8"
    )
    (tree / "deploy.yaml").write_text(
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\nspec:\n  containers:\n"
        "    - name: api\n      env:\n        - name: UNUSED_VAR\n          valueFrom:\n"
        "            secretKeyRef:\n              name: app\n              key: unused\n",
        encoding="utf-8",
    )

    # Render baseline skips unknown kinds, empty nodes, and control chars
    raw_toml = ignore.render_baseline(
        [
            {"kind": "unknown-kind", "node": "x"},
            {"kind": "no-binding-read", "node": ""},
            {"kind": "no-binding-read", "node": "env:.:BAD\u202e"},
            {"kind": "no-binding-read", "node": "env:.:A", "name": "A", "repository": "."},
            {"kind": "no-binding-read", "node": "env:.:A", "name": "A", "repository": "."},
            {
                "kind": "no-reference-read",
                "node": "aws-sm:prod/unused",
                "name": "",
                "repository": "",
            },
        ],
        reason="Initial baseline",
        expires="2027-01-01",
        owner="sec-team",
    )
    probe_file = tmp_path / "manual.toml"
    probe_file.write_text(raw_toml, encoding="utf-8")
    loaded_manual = ignore.load(str(probe_file))
    assert len(loaded_manual.rules) == 2
    assert loaded_manual.rules[0].owner == "sec-team"

    # Write baseline via `audit --write-baseline`
    baseline = tree / ignore.DEFAULT_NAME
    assert (
        main(
            [
                "audit",
                str(tree),
                "--write-baseline",
                str(baseline),
                "--baseline-reason",
                "Legacy onboarding",
                "--baseline-expires",
                "2027-06-01",
            ]
        )
        == 0
    )
    _out, err = capsys.readouterr()
    assert "wrote baseline" in err
    assert baseline.is_file()

    # Re-running `audit` auto-discovers `.keylineage-ignore.toml` and suppresses all baselined findings
    assert main(["audit", str(tree), "--as-of", "2026-12-15"]) == 0
    auto_out = capsys.readouterr().out
    assert "suppressed:" in auto_out
    assert "0 dead candidates, 0 broken references, 0 not known" in auto_out

    # `--show-suppressed` prints Suppressed section (both default and --by-risk and SARIF)
    assert main(["audit", str(tree), "--as-of", "2026-12-15", "--show-suppressed"]) == 0
    shown_out = capsys.readouterr().out
    assert "Suppressed (" in shown_out
    assert "reason: Legacy onboarding (expires 2027-06-01)" in shown_out

    assert (
        main(["audit", str(tree), "--as-of", "2026-12-15", "--by-risk", "--show-suppressed"]) == 0
    )
    assert "Suppressed (" in capsys.readouterr().out

    assert (
        main(
            [
                "audit",
                str(tree),
                "--format",
                "sarif",
                "--as-of",
                "2026-12-15",
                "--show-suppressed",
            ]
        )
        == 0
    )
    sarif_doc = json.loads(capsys.readouterr().out)
    run = sarif_doc["runs"][0]
    assert run["properties"]["suppressedCount"] >= 3
    assert all("suppressions" in res for res in run["results"])

    # Past expiry: rules no longer suppress and expired warning appears
    assert main(["audit", str(tree), "--as-of", "2028-01-01"]) == 0
    expired_out = capsys.readouterr().out
    assert "expired suppressions:" in expired_out
    assert "OPENAI_API_KEY" in expired_out

    # Default clock path when --as-of is omitted on a file with `expires`
    assert main(["audit", str(tree)]) == 0
    capsys.readouterr()

    # `--no-ignore` disables auto-discovery; combining `--ignore` + `--no-ignore` fails
    assert main(["audit", str(tree), "--no-ignore"]) == 0
    no_ig_out = capsys.readouterr().out
    assert "suppressed:" not in no_ig_out
    assert "OPENAI_API_KEY" in no_ig_out

    assert main(["audit", str(tree), "--ignore", str(baseline), "--no-ignore"]) == 1
    assert "cannot be used together" in capsys.readouterr().err

    # Workspace `ignore = ...` works and conflicts cleanly with `--ignore`
    ws_file = tmp_path / "keylineage.toml"
    ws_file.write_text(
        'keylineage = "workspace"\nversion = 1\nroot = "repo"\nignore = "repo/.keylineage-ignore.toml"\n',
        encoding="utf-8",
    )
    assert main(["audit", str(ws_file), "--as-of", "2026-12-15"]) == 0
    assert "suppressed:" in capsys.readouterr().out
    assert main(["audit", str(ws_file), "--ignore", str(baseline)]) == 1
    assert "say it once" in capsys.readouterr().err

    # Workspace without `ignore` key still auto-discovers `<root>/.keylineage-ignore.toml`
    ws_auto = tmp_path / "auto.toml"
    ws_auto.write_text(
        'keylineage = "workspace"\nversion = 1\nroot = "repo"\n',
        encoding="utf-8",
    )
    assert main(["audit", str(ws_auto), "--as-of", "2026-12-15"]) == 0
    assert "suppressed:" in capsys.readouterr().out


def test_audit_filtered_text_handles_in_use_copies_config_and_only_dead(tmp_path: Path):
    doc = {
        MARKER_KEY: "graph",
        "schema": SCHEMA,
        "repositories": ["."],
        "files": {"read": 2},
        "nodes": [
            {"id": "aws-sm:prod/live", "kind": "aws-secretsmanager", "attrs": {}},
            {"id": "vault:[secret]prod/live", "kind": "vault", "attrs": {}},
            {"id": "credential:c1", "kind": "credential", "attrs": {}},
            {"id": "aws-sm:prod/dead-only", "kind": "aws-secretsmanager", "attrs": {}},
            {
                "id": "gh-org-secret:github.com/acme:ORG_DEAD",
                "kind": "github-actions-secret",
                "attrs": {"level": "organisation", "visibility": "all"},
            },
            {
                "id": "gh-secret:.:CFG_VAL",
                "kind": "github-actions-secret",
                "attrs": {"non_secret": "yes"},
            },
            {"id": "k8s-secret:.:_/unused#k", "kind": "k8s-secret", "attrs": {}},
            {"id": "env:.:API_KEY", "kind": "env", "attrs": {"name": "API_KEY"}},
            {"id": "env:.:PLAIN", "kind": "env", "attrs": {"name": "PLAIN"}},
            {"id": "provider:openai", "kind": "provider", "attrs": {}},
        ],
        "edges": [
            {
                "src": "file:.:app.py",
                "dst": "aws-sm:prod/live",
                "kind": "mentions",
                "evidence": [{"file": "app.py", "line": 1, "reader": "written"}],
            },
            {
                "src": "aws-sm:prod/live",
                "dst": "credential:c1",
                "kind": "copy-of",
                "evidence": [{"file": "copies.toml", "line": 1, "reader": "copies.statement"}],
            },
            {
                "src": "vault:[secret]prod/live",
                "dst": "credential:c1",
                "kind": "copy-of",
                "evidence": [{"file": "copies.toml", "line": 1, "reader": "copies.statement"}],
            },
            {
                "src": "k8s-secret:.:_/unused#k",
                "dst": "aws-sm:prod/dead-only",
                "kind": "synced-from",
                "evidence": [{"file": "es.yaml", "line": 2, "reader": "k8s"}],
            },
            {
                "src": "k8s-secret:.:_/unused#k",
                "dst": "gh-org-secret:github.com/acme:ORG_DEAD",
                "kind": "synced-from",
                "evidence": [{"file": "es.yaml", "line": 3, "reader": "k8s"}],
            },
            {
                "src": "env:.:API_KEY",
                "dst": "provider:openai",
                "kind": "sent-to",
                "evidence": [{"file": "app.py", "line": 5, "reader": "python"}],
            },
        ],
        "gaps": [
            {"kind": "no-consumer-read", "node": "k8s-secret:.:_/unused#k"},
            {"kind": "no-binding-read", "node": "env:.:API_KEY"},
            {"kind": "no-binding-read", "node": "env:.:PLAIN"},
        ],
        "unresolved": [],
        "notes": [],
        "probes": [],
    }
    ig = tmp_path / ignore.DEFAULT_NAME
    ig.write_text(
        'keylineage = "ignore"\nversion = 1\n'
        '[[suppress]]\nkind = "no-binding-read"\nnode = "env:.:PLAIN"\nreason = "config"\n',
        encoding="utf-8",
    )
    loaded = ignore.load(str(ig))
    text = audit.audit(doc, ignore_file=loaded, show_suppressed=True)
    assert "In use (" in text
    assert "Copies of one credential (" in text
    assert "Config in secrets (" in text
    assert "In use as a key (" in text
    assert "Suppressed (1)" in text
    assert "aws-sm:prod/dead-only" in text
    assert "gh-org-secret:github.com/acme:ORG_DEAD" in text

    # Also exercise _format_places with >MAX_PLACES and empty/non-list
    assert audit._format_places([]) == ""
    assert "+1 more" in audit._format_places(
        [{"file": f"f{i}.py", "line": i} for i in range(1, audit.MAX_PLACES + 2)]
    )
    assert audit._format_places([{"file": "no_line.py", "line": 0}]) == "no_line.py"
    assert audit._format_suppressed_section([]) == []

    # Also exercise empty --by-risk with no findings / expired rule without as_of formatting
    empty_doc = {
        MARKER_KEY: "graph",
        "schema": SCHEMA,
        "repositories": ["."],
        "files": {"read": 0},
        "nodes": [],
        "edges": [],
        "gaps": [],
        "unresolved": [],
        "notes": [],
        "probes": [],
    }
    assert "keylineage audit:" in audit.audit(empty_doc, by_risk=True, show_suppressed=True)


def test_pr_check_respects_ignore_and_expired_rules(tmp_path: Path, capsys):
    repo = tmp_path / "gitrepo"
    repo.mkdir()
    git_env = {
        "GIT_AUTHOR_NAME": "test",
        "GIT_AUTHOR_EMAIL": "t@example.com",
        "GIT_COMMITTER_NAME": "test",
        "GIT_COMMITTER_EMAIL": "t@example.com",
        "PATH": "/usr/bin:/bin:/opt/homebrew/bin:/usr/local/bin",
    }
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=repo, env=git_env, check=True)
    (repo / "app.py").write_text("import os\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=repo, env=git_env, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "base"], cwd=repo, env=git_env, check=True)
    (repo / "app.py").write_text(
        "import os\nos.environ['NEW_SECRET_KEY']\nos.environ['LEGACY_FLAG']\n", encoding="utf-8"
    )
    subprocess.run(["git", "add", "app.py"], cwd=repo, env=git_env, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "head"], cwd=repo, env=git_env, check=True)
    ig = repo / ignore.DEFAULT_NAME
    ig.write_text(
        """
keylineage = "ignore"
version = 1

[[suppress]]
kind = "no-binding-read"
node = "env:.:LEGACY_FLAG"
reason = "Known flag"
expires = "2027-01-01"

[[suppress]]
kind = "no-binding-read"
node = "env:.:NEW_SECRET_KEY"
reason = "Old temporary override"
expires = "2026-01-01"
""",
        encoding="utf-8",
    )

    # On 2026-06-01: LEGACY_FLAG suppressed, NEW_SECRET_KEY expired -> 1 finding, exit 1
    assert main(["pr-check", "--base", "HEAD~1", "--root", str(repo), "--as-of", "2026-06-01"]) == 1
    md = capsys.readouterr().out
    assert "NEW_SECRET_KEY" in md
    assert "LEGACY_FLAG" not in md
    assert "Suppressed 1 finding via `.keylineage-ignore.toml`" in md
    assert "1 suppression rule in `.keylineage-ignore.toml` expired" in md

    # JSON & SARIF formats respect ignore_file too
    assert (
        main(
            [
                "pr-check",
                "--base",
                "HEAD~1",
                "--root",
                str(repo),
                "--format",
                "json",
                "--as-of",
                "2026-06-01",
            ]
        )
        == 1
    )
    js = json.loads(capsys.readouterr().out)
    assert js["count"] == 1 and js["suppressed_count"] == 1 and js["expired_suppressions"] == 1

    assert (
        main(
            [
                "pr-check",
                "--base",
                "HEAD~1",
                "--root",
                str(repo),
                "--format",
                "sarif",
                "--as-of",
                "2026-06-01",
            ]
        )
        == 1
    )
    sf = json.loads(capsys.readouterr().out)
    assert sf["runs"][0]["properties"]["findingCount"] == 1
    assert sf["runs"][0]["properties"]["suppressedCount"] == 1

    # On 2025-06-01: BOTH rules are active -> 0 findings, exit 0!
    assert main(["pr-check", "--base", "HEAD~1", "--root", str(repo), "--as-of", "2025-06-01"]) == 0
    zero_md = capsys.readouterr().out
    assert "adds none" in zero_md
    assert "Suppressed 2 findings" in zero_md

    # Direct library coverage of comment() with plural expired rules
    old_doc = scan.scan(str(repo))
    new_doc = {
        **old_doc,
        "gaps": [
            *old_doc["gaps"],
            {"kind": "no-binding-read", "node": "env:.:A", "detail": "a"},
            {"kind": "no-binding-read", "node": "env:.:B", "detail": "b"},
        ],
    }
    ig_two_exp = tmp_path / "two_exp.toml"
    ig_two_exp.write_text(
        'keylineage = "ignore"\nversion = 1\n'
        '[[suppress]]\nkind = "no-binding-read"\nnode = "env:.:A"\nreason = "r1"\nexpires = "2026-01-01"\n'
        '[[suppress]]\nkind = "no-binding-read"\nnode = "env:.:B"\nreason = "r2"\nexpires = "2026-01-01"\n',
        encoding="utf-8",
    )
    comment_txt, cnt = diff.comment(
        old_doc, new_doc, ignore_file=ignore.load(str(ig_two_exp)), as_of=date(2026, 6, 1)
    )
    assert cnt == 2 and "2 suppression rules" in comment_txt
    assert (
        prcheck.check(
            str(repo), "HEAD~1", ignore_file=ignore.load(str(ig)), as_of=date(2025, 6, 1)
        )[1]
        == 0
    )
    assert (
        sarif.pr_check_sarif(
            old_doc, new_doc, ignore_file=ignore.load(str(ig_two_exp)), as_of=date(2026, 6, 1)
        )[1]
        == 2
    )
