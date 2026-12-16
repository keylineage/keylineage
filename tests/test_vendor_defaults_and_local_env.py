"""Tests for `providers.toml` default-key flagging, local/gitignored env detection, and catalog provider inference."""

from __future__ import annotations

import json
import os
from pathlib import Path

from conftest import write_tree
from test_ui import everything_in

from keylineage import link, providers, sinks
from keylineage.audit import audit
from keylineage.diff import comment as pr_comment
from keylineage.diff import diff
from keylineage.model import Evidence
from keylineage.naming.apply import apply_plan
from keylineage.naming.check import evaluate
from keylineage.naming.plan import build_plan
from keylineage.naming.policy import load_policy_bytes
from keylineage.readers import rust
from keylineage.scan import scan, to_json
from keylineage.ui import page, rotations
from keylineage.walk import (
    MAX_GITIGNORE_PATTERN,
    MAX_GITIGNORE_RULES,
    Root,
    gitignored_dotenvs,
    walk_roots,
)

# --- Phase 1: Catalog hygiene & API -----------------------------------------------------------------


def test_reviewed_catalog_provider_slugs_and_vendor_product_key_filtering():
    cat = providers.catalog()
    for name, entry in cat.items():
        if entry.status == "reviewed":
            assert providers.PROVIDER_SLUG.fullmatch(entry.provider), (name, entry.provider)

    assert providers.vendor_product_key("OPENAI_API_KEY") is not None
    assert providers.vendor_product_key("OPENAI_API_KEY").provider == "openai"
    assert "openai" in providers.vendor_product_key("OPENAI_API_KEY").read_by
    assert providers.vendor_product_key("ANTHROPIC_API_KEY").provider == "anthropic"
    assert providers.vendor_product_key("SENTRY_DSN").provider == "sentry"
    assert providers.vendor_product_key("GOOGLE_APPLICATION_CREDENTIALS").provider == "gcp"
    assert providers.vendor_product_key("DD_API_KEY").provider == "datadog"

    # Generic, ambiguous, and unreviewed (`status = "rule"`) names must never attribute a product.
    for excluded in (
        "API_KEY",
        "TEST_API_KEY",
        "WEBHOOK_SECRET",
        "OAUTH_CLIENT_SECRET",
        "REGISTRY_PASSWORD",
        "ACCESS_KEY_SECRET",
        "SPACE_SIGNING_SECRET",
        "SUPABASE_TEST_KEY",
        "GIT_PASSWORD",
        "GENERIC_VCS_TOKEN",
        "CLERK_PUBLISHABLE_KEY",
        "OPENAI_ORG_ID",
        "UNKNOWN_CUSTOM_KEY",
    ):
        assert providers.vendor_product_key(excluded) is None, excluded

    # Unreviewed `status = "rule"` entry must return None.
    rule_entry_name = next(name for name, e in cat.items() if e.status == "rule")
    assert providers.vendor_product_key(rule_entry_name) is None

    # package_tokens extracts meaningful package names without stop words, including scoped/module paths.
    openai_tokens = providers.package_tokens(providers.vendor_product_key("OPENAI_API_KEY"))
    assert "openai" in openai_tokens
    assert "sdk" not in openai_tokens and "api" not in openai_tokens
    scoped_tokens = providers.package_tokens(
        providers.Entry(
            "openai",
            "key",
            "reviewed",
            ("@openai/sdk", "go:github.com/sashabaranov/go-openai", "ai", "sdk"),
        )
    )
    assert {"openai", "sashabaranov"} <= scoped_tokens
    assert "ai" not in scoped_tokens and "sdk" not in scoped_tokens


def test_rust_defaults_match_sinks_toml():
    expected = {
        sym: (sink.provider, sink.defaults[0].env)
        for sym, sink in sinks.for_language("rust").items()
        if sink.defaults
    }
    assert expected == rust.DEFAULTS
    assert rust.DEFAULTS["async_openai::Client::new"] == ("openai", "OPENAI_API_KEY")
    assert rust.DEFAULTS["async_openai::config::AzureConfig::default"] == (
        "azure-openai",
        "OPENAI_API_KEY",
    )


# --- Phase 2: Explicit "default key name for <product>" flagging ------------------------------------


def test_unbound_vendor_default_flagged_across_scan_audit_ui_diff_prcheck_whouses(tmp_path: Path):
    base_root = write_tree(tmp_path / "base", {"app.py": "import os\nx = 1\n"})
    head_root = write_tree(
        tmp_path / "head",
        {
            "app.py": (
                'import os\na = os.environ["OPENAI_API_KEY"]\nb = os.environ["CUSTOM_APP_SECRET"]\n'
            )
        },
    )
    base_doc = scan(base_root)
    head_doc = scan(head_root)

    gaps_by_node = {g["node"]: g for g in head_doc["gaps"]}
    openai_gap = gaps_by_node["env:.:OPENAI_API_KEY"]
    custom_gap = gaps_by_node["env:.:CUSTOM_APP_SECRET"]

    assert openai_gap["kind"] == "no-binding-read"
    assert openai_gap["vendor_default"] == "openai"
    assert "default key name for openai" in openai_gap["detail"]
    assert "local_signals" not in openai_gap

    # Non-catalog env var stays clean.
    assert "vendor_default" not in custom_gap
    assert "local_signals" not in custom_gap
    assert custom_gap["detail"] == "code reads it; nothing read in this repository binds that name"

    # Audit text includes explicit product default label.
    audit_text = audit(head_doc)
    assert "env:.:OPENAI_API_KEY   default key name for openai   app.py:2" in audit_text
    assert "env:.:CUSTOM_APP_SECRET   app.py:3" in audit_text

    # Diff & PR comment surface the product default detail.
    assert "default key name for openai" in diff(base_doc, head_doc)
    comment, count = pr_comment(base_doc, head_doc)
    assert count == 2
    assert "default key name for openai" in comment

    # UI embeds the tag logic and the enriched gap metadata.
    html = page(head_doc)
    assert '"default key name for " + gap.vendor_default' in html
    embedded_gaps = {g["node"]: g for g in everything_in(html)["graph"]["gaps"]}
    assert embedded_gaps["env:.:OPENAI_API_KEY"]["vendor_default"] == "openai"


def test_saved_schema_1_9_graph_without_vendor_default_field_still_shows_flag_in_audit():
    saved_doc = {
        "schema": "1.9",
        "repositories": ["."],
        "nodes": [
            {
                "id": "env:.:ANTHROPIC_API_KEY",
                "kind": "env",
                "attrs": {"repository": ".", "name": "ANTHROPIC_API_KEY"},
            }
        ],
        "edges": [],
        "gaps": [
            {
                "kind": "no-binding-read",
                "node": "env:.:ANTHROPIC_API_KEY",
                "detail": "code reads it; nothing read in this repository binds that name",
            }
        ],
    }
    assert "env:.:ANTHROPIC_API_KEY   default key name for anthropic" in audit(saved_doc)


def test_case_insensitive_pydantic_read_matches_catalog_while_case_sensitive_lowercase_does_not(
    tmp_path: Path,
):
    pydantic_root = write_tree(
        tmp_path / "pyd",
        {
            "settings.py": (
                "from pydantic_settings import BaseSettings\n"
                "class Settings(BaseSettings):\n"
                "    openai_api_key: str\n"
            )
        },
    )
    pyd_doc = scan(pydantic_root)
    (pyd_gap,) = pyd_doc["gaps"]
    assert pyd_gap["vendor_default"] == "openai"
    assert "default key name for openai" in pyd_gap["detail"]

    exact_root = write_tree(
        tmp_path / "exact",
        {"app.py": 'import os\nk = os.environ["openai_api_key"]\n'},
    )
    exact_doc = scan(exact_root)
    (exact_gap,) = exact_doc["gaps"]
    assert "vendor_default" not in exact_gap


# --- Phase 3: Local / gitignored .env detection & security ------------------------------------------


def test_gitignored_dotenv_does_not_trigger_key_in_file_and_preserves_config_shape(tmp_path: Path):
    root = write_tree(
        tmp_path / "repo",
        {
            ".gitignore": ".env\n.env.local\n!.env.example\n",
            ".env": "OPENAI_API_KEY=sk-super-secret-value-999\nPORT=8080\n",
            "app.py": ('import os\nk = os.environ["OPENAI_API_KEY"]\np = os.environ["PORT"]\n'),
        },
    )
    doc = scan(root)
    serialized = to_json(doc)
    assert "sk-super-secret-value-999" not in serialized
    assert doc["files"]["read"] == 2  # .gitignore is NEVER counted in files_read!

    gaps_by_node = {g["node"]: g for g in doc["gaps"]}
    openai_gap = gaps_by_node["env:.:OPENAI_API_KEY"]
    assert openai_gap["kind"] == "set-in-file"
    assert openai_gap["vendor_default"] == "openai"
    assert "default key name for openai" in openai_gap["detail"]
    assert "matched by .gitignore; verify not tracked in git" in openai_gap["detail"]

    set_in_edges = {e["src"]: e["attrs"] for e in doc["edges"] if e["kind"] == "set-in"}
    assert set_in_edges["env:.:OPENAI_API_KEY"] == {"gitignored": "yes", "how": "literal"}
    # Config shape is preserved on gitignored literal `PORT=8080`.
    assert set_in_edges["env:.:PORT"] == {
        "gitignored": "yes",
        "how": "literal",
        "shape": "number",
    }
    port_node = next(n for n in doc["nodes"] if n["id"] == "env:.:PORT")
    assert port_node["attrs"].get("non_secret") == "yes"

    audit_text = audit(doc)
    assert "a local .env literal (gitignored; verify untracked) in .env:1" in audit_text
    assert "default key name for openai" in audit_text


def test_committed_dotenv_and_mixed_committed_plus_gitignored_still_flag_key_in_file(
    tmp_path: Path,
):
    # Committed .env (no .gitignore) -> Broken key-in-file
    committed_root = write_tree(
        tmp_path / "committed",
        {
            ".env": "OPENAI_API_KEY=sk-committed\n",
            "app.py": 'import os\nos.environ["OPENAI_API_KEY"]\n',
        },
    )
    assert [g["kind"] for g in scan(committed_root)["gaps"]] == ["key-in-file"]

    # Mixed: gitignored .env + committed prod.env -> gitignored NEVER masks committed leak!
    mixed_root = write_tree(
        tmp_path / "mixed",
        {
            ".gitignore": ".env\n",
            ".env": "OPENAI_API_KEY=sk-local\n",
            "prod.env": "OPENAI_API_KEY=sk-leaked\n",
            "app.py": 'import os\nos.environ["OPENAI_API_KEY"]\n',
        },
    )
    mixed_doc = scan(mixed_root)
    assert [g["kind"] for g in mixed_doc["gaps"]] == ["key-in-file"]
    assert "written out in prod.env, not taken from a store" in mixed_doc["gaps"][0]["detail"]


def test_secret_file_path_in_committed_dotenv_is_not_key_in_file(tmp_path: Path):
    root = write_tree(
        tmp_path / "gcp",
        {
            ".env": "GOOGLE_APPLICATION_CREDENTIALS=/etc/gcp/sa.json\n",
            "app.py": 'import os\nos.environ["GOOGLE_APPLICATION_CREDENTIALS"]\n',
        },
    )
    doc = scan(root)
    (gap,) = doc["gaps"]
    assert gap["kind"] == "set-in-file"
    assert gap["vendor_default"] == "gcp"


def test_gitignore_edge_cases_negation_anchoring_dir_only_multirepo_and_symlinks(tmp_path: Path):
    root = write_tree(
        tmp_path / "ws",
        {
            "repo-a/.git/HEAD": "",
            "repo-a/.gitignore": (
                "# comment\n.env*\n!.env.example\n/.env.rootonly\ndir_only.env/\nsecrets/\n"
            ),
            "repo-a/.env": "K=1\n",
            "repo-a/.env.example": "K=\n",
            "repo-a/sub/.gitignore": "!.env.subkeep\n",
            "repo-a/sub/.env.subkeep": "K=1\n",
            "repo-a/sub/.env.local": "K=1\n",
            "repo-a/dir_only.env": "K=1\n",
            "repo-a/secrets/.env": "K=1\n",
            "repo-a/sub/.env.rootonly": "K=1\n",
            "repo-b/.git/HEAD": "",
            "repo-b/.env": "K=1\n",
        },
    )
    # Also test anchored-only pattern in repo-c
    write_tree(
        tmp_path / "ws" / "repo-c",
        {
            ".git/HEAD": "",
            ".gitignore": "/.env\n",
            ".env": "K=1\n",
            "sub/.env": "K=1\n",
        },
    )
    # Symlinked .gitignore in repo-d must never be followed
    write_tree(
        tmp_path / "ws" / "repo-d",
        {
            ".git/HEAD": "",
            ".env": "K=1\n",
        },
    )
    outside = tmp_path / "outside_ignore"
    outside.write_text(".env\n", encoding="utf-8")
    os.symlink(outside, tmp_path / "ws" / "repo-d" / ".gitignore")

    files, _, repos, where = walk_roots([Root(root)])
    ignored = gitignored_dotenvs(files, where, repos)

    assert "repo-a/.env" in ignored
    assert "repo-a/.env.example" not in ignored
    assert "repo-a/sub/.env.subkeep" not in ignored
    assert "repo-a/sub/.env.local" in ignored
    assert "repo-a/dir_only.env" not in ignored  # dir-only rule does not match file
    assert "repo-a/secrets/.env" in ignored  # ignored parent directory
    assert "repo-b/.env" not in ignored  # cross-repo isolation
    assert "repo-c/.env" in ignored  # anchored matches root
    assert "repo-c/sub/.env" not in ignored  # anchored does not match subdir
    assert "repo-d/.env" not in ignored  # symlinked .gitignore not followed


def test_gitignore_rule_count_cap_fails_closed(tmp_path: Path):
    # Putting `.env*` FIRST and exceeding MAX_GITIGNORE_RULES must fail closed (ignore the whole
    # file) rather than silently truncating trailing `!` negation rules.
    lines = [".env*"] + [f"dummy_{i}.env" for i in range(MAX_GITIGNORE_RULES)] + ["!.env"]
    root = write_tree(
        tmp_path / "capped",
        {".gitignore": "\n".join(lines) + "\n", ".env": "K=1\n"},
    )
    files, _, repos, where = walk_roots([Root(root)])
    assert gitignored_dotenvs(files, where, repos) == frozenset()


def test_gitignore_parser_and_walk_edge_cases(tmp_path: Path):
    # Trailing spaces (unescaped stripped, backslash-escaped preserved, double-backslash stripped),
    # escaped leading #/!, degenerate patterns (`!`, `/`, `//`, over-length), binary .gitignore,
    # and defensive absolute-path termination in `_ancestors`.
    root = write_tree(
        tmp_path / "edge",
        {
            ".gitignore": (
                ".env   \n"
                "sp\\ \n"
                ".env.bs\\\\ \n"
                "\\#.env\n"
                "\\!.env\n"
                "!\n"
                f"{'a' * (MAX_GITIGNORE_PATTERN + 1)}\n"
                "/\n"
                "//\n"
            ),
            ".env": "K=1\n",
            "sp /.env": "K=1\n",
            ".env.bs\\": "K=1\n",
            "#.env": "K=1\n",
            "!.env": "K=1\n",
        },
    )
    files, _, repos, where = walk_roots([Root(root)])
    ignored = gitignored_dotenvs(files, where, repos)
    assert ".env" in ignored
    assert "sp /.env" in ignored

    # Binary / non-UTF-8 `.gitignore` is skipped cleanly when `read_text` returns a `Note`.
    bin_root = write_tree(tmp_path / "binary_gi", {".env": "K=1\n"})
    (Path(bin_root) / ".gitignore").write_bytes(b"\x00\x80\x81.env\n")
    bin_files, _, bin_repos, bin_where = walk_roots([Root(bin_root)])
    assert gitignored_dotenvs(bin_files, bin_where, bin_repos) == frozenset()

    # Absolute POSIX paths passed directly to `gitignored_dotenvs` terminate cleanly at `/`.
    abs_root = write_tree(tmp_path / "abs_gi", {".gitignore": ".env\n", ".env": "K=1\n"})
    assert (
        gitignored_dotenvs(
            ["/.gitignore", "/.env"],
            {"/.gitignore": (str(abs_root), ".gitignore")},
        )
        == frozenset()
    )


def test_gitignored_non_literal_audit_and_local_signal_edge_cases(tmp_path: Path):
    # 1. Gitignored `.env` with a non-literal `set-in` (`how="empty"`) renders `(gitignored)` in audit.
    gi_empty_root = write_tree(
        tmp_path / "gi_empty",
        {
            ".gitignore": ".env\n",
            ".env": "OPENAI_API_KEY=\n",
            "app.py": 'import os\nos.environ["OPENAI_API_KEY"]\n',
        },
    )
    gi_empty_doc = scan(gi_empty_root)
    assert "empty in (gitignored) .env:1" in audit(gi_empty_doc)

    # 2. CommonJS `require("dotenv/config")` records a local loader; non-dotenv `source` does not.
    cjs_root = write_tree(
        tmp_path / "cjs_and_shell",
        {
            "app.js": 'require("dotenv/config");\nconst k = process.env.OPENAI_API_KEY;\n',
            "run.sh": "source ./helpers.sh\n. /etc/profile\n",
        },
    )
    cjs_gap = next(g for g in scan(cjs_root)["gaps"] if g["node"] == "env:.:OPENAI_API_KEY")
    assert cjs_gap["local_signals"] == ["dotenv/config in app.js:1"]

    # 3. Case-insensitive (`case_any=True`) read joins developer-shell signals from `.mcp.json`.
    case_root = write_tree(
        tmp_path / "case_shell",
        {
            "settings.py": (
                "from pydantic_settings import BaseSettings\n"
                "class S(BaseSettings):\n"
                "    openai_api_key: str\n"
            ),
            ".mcp.json": json.dumps(
                {
                    "mcpServers": {
                        "local-ai": {
                            "command": "npx",
                            "env": {"OPENAI_API_KEY": "${OPENAI_API_KEY}"},
                        }
                    }
                }
            ),
        },
    )
    case_gap = next(
        g for g in scan(case_root)["gaps"] if g["node"].casefold() == "env:.:openai_api_key"
    )
    assert case_gap["local_signals"] == ["developer shell in .mcp.json:1"]

    # 4. `_local_signals` deduplicates identical `(file, line, text)` loaders from distinct readers.
    dup_loaders = {
        ".": {
            Evidence("app.py", 1, "python-env", "load_dotenv()"),
            Evidence("app.py", 1, "other-reader", "load_dotenv()"),
        }
    }
    assert link._local_signals(dup_loaders, ".", "OPENAI_API_KEY", False, {}) == [
        "load_dotenv() in app.py:1"
    ]


def test_audit_ignores_malformed_vendor_default_and_handles_deploys_local_signals_and_empty_loaders(
    tmp_path: Path,
):
    # 1. Malformed vendor_default: None must not print "default key name for None"
    malformed = {
        "schema": "1.9",
        "repositories": ["."],
        "nodes": [
            {
                "id": "env:.:CUSTOM_KEY",
                "kind": "env",
                "attrs": {"repository": ".", "name": "CUSTOM_KEY"},
            }
        ],
        "edges": [],
        "gaps": [
            {
                "kind": "no-binding-read",
                "node": "env:.:CUSTOM_KEY",
                "vendor_default": None,
                "detail": "code reads it",
            }
        ],
    }
    assert "default key name for None" not in audit(malformed)

    # 2. Empty compose env_file: [] / "" and falsy pydantic env_file=False / "" emit NO local_signals
    empty_loaders = write_tree(
        tmp_path / "empty_loaders",
        {
            "compose.yaml": 'services:\n  a:\n    env_file: []\n  b:\n    env_file: ""\n',
            "settings.py": (
                "from pydantic_settings import BaseSettings, SettingsConfigDict\n"
                "class A(BaseSettings):\n"
                '    model_config = SettingsConfigDict(env_file="")\n'
                "    openai_api_key: str\n"
                "class B(BaseSettings, env_file=False):\n"
                "    port: int = 1\n"
            ),
        },
    )
    empty_doc = scan(empty_loaders)
    oai_gap = next(g for g in empty_doc["gaps"] if g["node"].casefold() == "env:.:openai_api_key")
    assert "local_signals" not in oai_gap

    # 3. Pydantic class-keyword env_file=".env" and `--deploys` compose env_file propagate cleanly
    kw_root = write_tree(
        tmp_path / "kw_loader",
        {
            "settings.py": (
                "from pydantic_settings import BaseSettings\n"
                'class S(BaseSettings, env_file=".env"):\n'
                "    openai_api_key: str\n"
            )
        },
    )
    kw_gap = next(
        g for g in scan(kw_root)["gaps"] if g["node"].casefold() == "env:.:openai_api_key"
    )
    assert kw_gap["local_signals"] == ["pydantic env_file in settings.py:2"]

    deploys_root = write_tree(
        tmp_path / "deploys_local",
        {
            "app/.git/HEAD": "",
            "app/main.py": 'import os\nos.environ["OPENAI_API_KEY"]\n',
            "deploy/.git/HEAD": "",
            "deploy/compose.yaml": "services:\n  app:\n    image: app\n    env_file: .env\n",
        },
    )
    dep_doc = scan(deploys_root, deploys=[("deploy", "app")])
    dep_gap = next(g for g in dep_doc["gaps"] if g["node"] == "env:app:OPENAI_API_KEY")
    assert dep_gap["local_signals"] == ["compose env_file in deploy/compose.yaml:4"]


def test_positive_local_signals_and_sanitization_and_multicore_determinism(tmp_path: Path):
    root = write_tree(
        tmp_path / "local_app",
        {
            "config.py": (
                "import os\n"
                "from dotenv import load_dotenv\n"
                'load_dotenv(".env.secret-arg-do-not-leak")\n'
                'k = os.environ["OPENAI_API_KEY"]\n'
            ),
            "settings.py": (
                "from pydantic_settings import BaseSettings, SettingsConfigDict\n"
                "class S(BaseSettings):\n"
                '    model_config = SettingsConfigDict(env_file=".env")\n'
                "    port: int = 8000\n"
            ),
            "server.ts": 'import "dotenv/config";\nimport dotenv from "dotenv";\ndotenv.config();\n',
            "compose.yaml": "services:\n  api:\n    image: api\n    env_file:\n      - .env\n",
            "run.sh": "source .env\n",
            ".mcp.json": json.dumps(
                {
                    "mcpServers": {
                        "local-ai": {
                            "command": "npx",
                            "env": {"OPENAI_API_KEY": "${OPENAI_API_KEY}"},
                        }
                    }
                }
            ),
        },
    )
    doc1 = scan(root, jobs=1)
    doc4 = scan(root, jobs=4)
    assert to_json(doc1) == to_json(doc4)
    assert "secret-arg-do-not-leak" not in to_json(doc1)

    gap = next(g for g in doc1["gaps"] if g["node"] == "env:.:OPENAI_API_KEY")
    assert gap["vendor_default"] == "openai"
    assert "local_signals" in gap
    # Capped at MAX_LOCAL_SIGNALS (3) + "+N more"
    assert len(gap["local_signals"]) == 4
    assert gap["local_signals"][0].startswith("developer shell in .mcp.json:")
    assert gap["local_signals"][-1].startswith("+")
    assert "likely local:" in audit(doc1)

    # Hostile filename in local_signals is sanitized across audit, prcheck, and UI.
    hostile_name = "a|b[x](http://evil)<script>\u202e.py"
    hostile_root = write_tree(
        tmp_path / "hostile",
        {
            "app.py": 'import os\nos.environ["OPENAI_API_KEY"]\n',
            hostile_name: "from dotenv import load_dotenv\nload_dotenv()\n",
        },
    )
    hostile_doc = scan(hostile_root)
    hostile_gap = next(g for g in hostile_doc["gaps"] if g["node"] == "env:.:OPENAI_API_KEY")
    assert "\u202e" not in hostile_gap["detail"]
    for sig in hostile_gap.get("local_signals", []):
        assert "\u202e" not in sig
    comment, _ = pr_comment({"nodes": [], "edges": [], "gaps": []}, hostile_doc)
    assert "\u202e" not in comment


# --- Phase 4: Naming, Rotation, & bound-not-named ---------------------------------------------------


def test_naming_check_uses_catalog_fallback_only_for_proven_secrets():
    policy = load_policy_bytes(
        b"""\
[naming]
separator = "__"
segments = ["provider", "project", "role"]

[naming.providers]
openai = "OPENAI"
azure-openai = "AZURE_OPENAI"

[naming.projects]
"app" = "core"

[naming.keys."OPENAI_API_KEY"]
role = "chat"
"""
    )
    # 1. Bound to a store with NO sent-to -> resolves via catalog fallback with provider_source="catalog"
    bound_doc = {
        "repositories": ["app"],
        "nodes": [
            {
                "id": "env:app:OPENAI_API_KEY",
                "kind": "env",
                "attrs": {"repository": "app", "name": "OPENAI_API_KEY"},
            },
            {
                "id": "env:app:ANTHROPIC_API_KEY",
                "kind": "env",
                "attrs": {"repository": "app", "name": "ANTHROPIC_API_KEY"},
            },
            {"id": "k8s-secret:app:_/app#oai", "kind": "k8s-secret", "attrs": {"unit": "app"}},
            {"id": "k8s-secret:app:_/app#ant", "kind": "k8s-secret", "attrs": {"unit": "app"}},
        ],
        "edges": [
            {
                "src": "env:app:OPENAI_API_KEY",
                "dst": "k8s-secret:app:_/app#oai",
                "kind": "bound-to",
            },
            {
                "src": "env:app:ANTHROPIC_API_KEY",
                "dst": "k8s-secret:app:_/app#ant",
                "kind": "bound-to",
            },
        ],
    }
    report = evaluate(bound_doc, policy)
    by_name = {i["name"]: i for i in report["items"]}
    assert by_name["OPENAI_API_KEY"]["status"] == "rename"
    assert by_name["OPENAI_API_KEY"]["provider"] == "openai"
    assert by_name["OPENAI_API_KEY"]["provider_source"] == "catalog"
    assert "(catalog default)" in by_name["OPENAI_API_KEY"]["detail"]
    assert by_name["OPENAI_API_KEY"]["target"] == "OPENAI__CORE__CHAT"

    # Undeclared provider (`anthropic` not in [naming.providers] and not a recipe provider)
    # stays `missing-provider` with an actionable catalog hint so `naming apply` can never fail idempotency.
    assert by_name["ANTHROPIC_API_KEY"]["status"] == "missing-provider"
    assert "default key name for anthropic (catalog)" in by_name["ANTHROPIC_API_KEY"]["detail"]
    assert "[naming.providers]" in by_name["ANTHROPIC_API_KEY"]["detail"]

    # Once `anthropic` IS declared in [naming.providers], catalog fallback resolves cleanly.
    policy_with_anthropic = load_policy_bytes(
        b"""\
[naming]
separator = "__"
segments = ["provider", "project", "role"]

[naming.providers]
openai = "OPENAI"
anthropic = "ANTHROPIC"

[naming.projects]
"app" = "core"
"""
    )
    by_name_with_ant = {i["name"]: i for i in evaluate(bound_doc, policy_with_anthropic)["items"]}
    assert by_name_with_ant["ANTHROPIC_API_KEY"]["status"] == "needs-metadata"
    assert by_name_with_ant["ANTHROPIC_API_KEY"]["provider"] == "anthropic"
    assert by_name_with_ant["ANTHROPIC_API_KEY"]["provider_source"] == "catalog"

    # 2. Proven sent-to ALWAYS overrides catalog.
    override_doc = {
        "repositories": ["app"],
        "nodes": [
            {
                "id": "env:app:OPENAI_API_KEY",
                "kind": "env",
                "attrs": {"repository": "app", "name": "OPENAI_API_KEY"},
            },
            {"id": "provider:azure-openai", "kind": "provider", "attrs": {}},
        ],
        "edges": [
            {"src": "env:app:OPENAI_API_KEY", "dst": "provider:azure-openai", "kind": "sent-to"}
        ],
    }
    override_item = evaluate(override_doc, policy)["items"][0]
    assert override_item["provider"] == "azure-openai"
    assert "provider_source" not in override_item

    # 3. Unproven (no store binding, no sent-to, no naming.keys rule) stays not-proven with enriched detail.
    bare_policy = load_policy_bytes(b"[naming]\n")
    unproven_doc = {
        "repositories": ["app"],
        "nodes": [
            {
                "id": "env:app:OPENAI_API_KEY",
                "kind": "env",
                "attrs": {"repository": "app", "name": "OPENAI_API_KEY"},
            }
        ],
        "edges": [],
    }
    unproven_item = evaluate(unproven_doc, bare_policy)["items"][0]
    assert unproven_item["status"] == "not-proven"
    assert "default key name for openai" in unproven_item["detail"]


def test_catalog_resolved_naming_plan_and_apply_is_idempotent(tmp_path: Path):
    # Bound OPENAI_API_KEY with NO sent-to edge -> resolved via catalog -> plan & apply verify cleanly!
    root = write_tree(
        tmp_path / "rename_repo",
        {
            "app.py": 'import os\nkey = os.environ["OPENAI_API_KEY"]\n',
            "deploy.yaml": (
                "apiVersion: v1\nkind: Pod\nmetadata:\n  name: app\nspec:\n  containers:\n"
                "    - name: c\n      env:\n        - name: OPENAI_API_KEY\n"
                "          valueFrom:\n            secretKeyRef:\n              name: llm\n              key: oai\n"
            ),
        },
    )
    policy_toml = (
        '[naming]\nseparator = "__"\nsegments = ["provider", "project", "role"]\n'
        '[naming.projects]\n"." = "core"\n'
        '[naming.keys."OPENAI_API_KEY"]\nrole = "chat"\n'
    )
    policy = load_policy_bytes(policy_toml.encode("utf-8"))
    plan = build_plan(root, policy, policy_toml, mode="atomic", scope="all")
    assert [(r.old_name, r.new_name, r.provider) for r in plan.renames] == [
        ("OPENAI_API_KEY", "OPENAI__CORE__CHAT", "openai")
    ]
    result = apply_plan(plan, plan.digest(), root)
    assert result.verified is True
    assert result.files_written == ("app.py", "deploy.yaml")
    assert 'os.environ["OPENAI__CORE__CHAT"]' in (Path(root) / "app.py").read_text(encoding="utf-8")


def test_ui_rotations_surfaces_catalog_providers_without_claiming_sent_to_or_locking_picker():
    doc = {
        "repositories": ["."],
        "nodes": [
            {"id": "vault:[secret]app/oai#key", "kind": "vault", "attrs": {}},
            {"id": "vault:[secret]app/ant#key", "kind": "vault", "attrs": {}},
            {
                "id": "env:.:OPENAI_API_KEY",
                "kind": "env",
                "attrs": {"repository": ".", "name": "OPENAI_API_KEY"},
            },
            {
                "id": "env:.:ANTHROPIC_API_KEY",
                "kind": "env",
                "attrs": {"repository": ".", "name": "ANTHROPIC_API_KEY"},
            },
        ],
        "edges": [
            {"src": "env:.:OPENAI_API_KEY", "dst": "vault:[secret]app/oai#key", "kind": "bound-to"},
            {
                "src": "env:.:ANTHROPIC_API_KEY",
                "dst": "vault:[secret]app/ant#key",
                "kind": "bound-to",
            },
        ],
        "gaps": [],
    }
    rots = rotations(doc)
    oai = rots["vault:[secret]app/oai#key"]
    assert oai["providers"] == []
    assert oai["catalog_providers"] == ["openai"]
    assert "openai-api-key" in oai["commands"]
    # Fallback recipe picker remains unlocked even for anthropic (which has no dedicated recipe).
    ant = rots["vault:[secret]app/ant#key"]
    assert ant["providers"] == []
    assert ant["catalog_providers"] == ["anthropic"]
    assert len(ant["commands"]) > 1


def test_bound_vendor_default_downgrades_to_bound_not_read_only_when_sdk_or_aggregator_referenced(
    tmp_path: Path,
):
    job = '{\n  "env": {\n    "ANTHROPIC_API_KEY": "{{secrets/ml/anthropic}}"\n  }\n}\n'

    # Repo uses litellm aggregator without spelling ANTHROPIC_API_KEY -> downgraded to bound-not-read
    with_sdk = write_tree(
        tmp_path / "with_sdk",
        {
            "job.json": job,
            "app.py": 'import litellm\nlitellm.completion(model="claude-3-5-sonnet")\n',
        },
    )
    sdk_doc = scan(with_sdk)
    (sdk_gap,) = sdk_doc["gaps"]
    assert sdk_gap["kind"] == "bound-not-read"
    assert "default key name for anthropic" in sdk_gap["detail"]

    # Repo has zero mention of anthropic or aggregators -> stays dead bound-not-named
    without_sdk = write_tree(
        tmp_path / "without_sdk",
        {
            "job.json": job,
            "app.py": 'print("hello world")\n',
        },
    )
    dead_doc = scan(without_sdk)
    (dead_gap,) = dead_doc["gaps"]
    assert dead_gap["kind"] == "bound-not-named"
