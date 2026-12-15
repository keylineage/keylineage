"""The showcase keylineage.io serves: pages built from examples/showcase/ that hold nothing of the machine that built them, and still show what they are there to show."""

from __future__ import annotations

import filecmp
import getpass
import json
import re
import shlex
import shutil
import socket
import subprocess
from pathlib import Path

import pytest

from keylineage.cli import main

ROOT = Path(__file__).parent.parent
SHOWCASE = ROOT / "examples" / "showcase"
SCRIPT = ROOT / "scripts" / "build_showcase.sh"
DATA = re.compile(r'<script id="graph" type="application/json">(.*?)</script>', re.DOTALL)
TITLE = "acme (illustrative): where secrets are referenced and stored"
DIFF_TITLE = "acme (illustrative): what one pull request changes"
# The files the pull request the diff page shows changed; everything else in the repository is the same.
PULL_REQUEST = {
    "app/receipts.py",
    "deploy/templates/deployment.yaml",
    "deploy/templates/externalsecret.yaml",
}


def build(where: Path, monkeypatch) -> dict[str, str]:
    """The two pages, made by the commands scripts/build_showcase.sh runs, from a copy of the showcase at `where`."""
    copy = where / "showcase"
    shutil.copytree(SHOWCASE, copy)
    monkeypatch.chdir(copy)
    out = where / "out"
    out.mkdir()
    assert main(["scan", "base.workspace.toml", "--json", str(out / "base.json")]) == 0
    assert (
        main(
            [
                "ui",
                "showcase.workspace.toml",
                "--policy",
                "naming.toml",
                "--title",
                TITLE,
                "--out",
                str(out / "index.html"),
            ]
        )
        == 0
    )
    assert (
        main(
            [
                "ui",
                "showcase.workspace.toml",
                "--policy",
                "naming.toml",
                "--diff",
                str(out / "base.json"),
                "--title",
                DIFF_TITLE,
                "--out",
                str(out / "diff.html"),
            ]
        )
        == 0
    )
    return {name: (out / name).read_text(encoding="utf-8") for name in ("index.html", "diff.html")}


def data_of(text: str) -> dict:
    (found,) = DATA.findall(text)
    return json.loads(found)


@pytest.fixture(scope="module")
def pages(tmp_path_factory) -> dict[str, str]:
    with pytest.MonkeyPatch.context() as monkeypatch:
        return build(tmp_path_factory.mktemp("built"), monkeypatch)


def test_the_pages_are_the_same_bytes_wherever_and_by_whomever_they_are_built(
    tmp_path, monkeypatch, capsys
):
    first = build(tmp_path / "one", monkeypatch)
    for name in ("HOME", "USER", "LOGNAME", "HOSTNAME", "TMPDIR"):
        monkeypatch.setenv(name, f"/sentinel-{name.lower()}-zq7")
    second = build(tmp_path / "two" / "deeper", monkeypatch)
    capsys.readouterr()

    assert first == second
    text = "".join(first.values())
    assert "sentinel" not in text and "zq7" not in text
    assert str(tmp_path) not in text and str(tmp_path.resolve()) not in text
    assert str(ROOT) not in text and str(ROOT.resolve()) not in text
    assert str(Path.home()) not in text
    user = getpass.getuser()
    assert f"/{user}/" not in text and f"{user}@" not in text and f"\\{user}\\" not in text
    host = socket.gethostname()
    if len(host) > 3:
        assert host not in text
    # A path of this machine has none of these beginnings; the page's own paths are the graph's.
    assert not re.search(r"(?<![\w.])(/Users/|/home/|/private/|/var/folders/|[A-Z]:\\\\)", text)


@pytest.mark.skipif(shutil.which("uv") is None, reason="the script runs keylineage through uv")
def test_the_script_writes_those_pages(tmp_path, pages):
    out = tmp_path / "site" / "demo"
    done = subprocess.run(
        ["sh", str(SCRIPT), str(out)], capture_output=True, text=True, check=False, timeout=600
    )

    assert done.returncode == 0, done.stderr
    assert sorted(path.name for path in out.iterdir()) == ["diff.html", "index.html"]
    for name, text in pages.items():
        assert (out / name).read_text(encoding="utf-8") == text


@pytest.mark.skipif(shutil.which("uv") is None, reason="the script runs keylineage through uv")
def test_the_script_refuses_a_page_that_holds_a_path_of_the_machine(tmp_path):
    """The check the script ends with: given the policy by its full path, the page shows that path, and nothing is written.

    The script is changed in a copy only; the copy reads this checkout, as the script does.
    """
    script = SCRIPT.read_text(encoding="utf-8")
    leaky = script.replace(
        'root=$(cd "$(dirname "$0")/.." && pwd -P)', f"root={shlex.quote(str(ROOT.resolve()))}"
    ).replace(
        '--policy naming.toml --title "$title"', '--policy "$PWD/naming.toml" --title "$title"'
    )
    assert leaky.count(str(ROOT.resolve())) == 1 and '"$PWD/naming.toml"' in leaky
    (tmp_path / "leaky.sh").write_text(leaky, encoding="utf-8")
    out = tmp_path / "out"
    done = subprocess.run(
        ["sh", str(tmp_path / "leaky.sh"), str(out)],
        capture_output=True,
        text=True,
        check=False,
        timeout=600,
    )

    assert done.returncode == 1
    assert (
        f"index.html holds '{ROOT.resolve()}', which is of the machine that built it" in done.stderr
    )
    assert list(out.iterdir()) == []


def test_the_page_shows_every_kind_of_thing_it_is_there_to_show(pages):
    found = data_of(pages["index.html"])
    graph = found["graph"]
    kinds = {node["kind"] for node in graph["nodes"]}
    edges = {
        (edge["src"].split(":")[0], edge["kind"], edge["dst"].split(":")[0])
        for edge in graph["edges"]
    }
    gaps = {gap["kind"] for gap in graph["gaps"]}

    # Several repositories, and what they share.
    assert len(graph["repositories"]) == 5
    assert found["shared"]
    # Entra applications, with Graph and Azure (RBAC) permissions, and one held too broadly.
    assert ("entra-app", "allows", "azure-permission") in edges
    permissions = {
        node["id"].split(":")[1] for node in graph["nodes"] if node["kind"] == "azure-permission"
    }
    assert {"rbac", "app-role", "api-access"} <= permissions
    assert {"entra-broad-permission", "not-usable"} <= gaps
    # External Secrets syncing Kubernetes secrets from Key Vault and from Vault.
    assert ("k8s-secret", "synced-from", "azure-kv") in edges
    assert ("k8s-secret", "synced-from", "vault") in edges
    # GitHub Actions secrets, of repositories and of the organisation.
    assert {"github-actions-secret", "github-store"} <= kinds
    assert any(node["id"].startswith("gh-org-secret:") for node in graph["nodes"])
    # Dead candidates in several kinds of store, each with a clean command to copy.
    (dead,) = [
        group for group in found["audits"][""]["groups"] if group["title"] == "Dead candidates"
    ]
    dead_nodes = {item["node"] for section in dead["sections"] for item in section["items"]}
    assert len({node.split(":")[0] for node in dead_nodes}) >= 4
    assert found["clean"]
    # Rotation commands, and naming that some names follow and most do not.
    assert found["rotations"]
    statuses = {row["status"] for row in found["naming"]["by_node"].values()}
    assert "compliant" in statuses and len(statuses) >= 3


def test_the_diff_page_shows_one_pull_request_that_leaves_a_key_unused(pages):
    diff = data_of(pages["diff.html"])["diff"]

    assert [item["node"] for item in diff["opened_findings"]] == [
        "azure-kv:acme-prod-kv/sendgrid-api-key"
    ]
    assert [item["node"] for item in diff["closed_findings"]] == [
        "azure-kv:acme-prod-kv/postmark-server-token"
    ]
    assert "env:github.com/acme/payments-api:POSTMARK_SERVER_TOKEN" in diff["added_nodes"]
    # A removed node is not in the graph the page holds, so the overlay carries it whole.
    removed = {node["id"] for node in diff["removed_nodes"]}
    assert "env:github.com/acme/payments-api:SENDGRID_API_KEY" in removed


def test_the_base_differs_from_the_repository_only_by_the_pull_request():
    def files(top: Path) -> set[str]:
        return {path.relative_to(top).as_posix() for path in top.rglob("*") if path.is_file()}

    head, base = SHOWCASE / "repos" / "payments-api", SHOWCASE / "before" / "payments-api"
    assert files(head) == files(base)
    changed = {
        name for name in files(head) if not filecmp.cmp(head / name, base / name, shallow=False)
    }
    assert changed == PULL_REQUEST
    workspaces = [
        (SHOWCASE / name).read_text(encoding="utf-8").split('keylineage = "workspace"')[1]
        for name in ("showcase.workspace.toml", "base.workspace.toml")
    ]
    assert workspaces[0].replace("repos/payments-api", "before/payments-api") == workspaces[1]


def test_the_showcase_names_no_one_real():
    """Its logins, accounts and addresses are illustrative: acme's, or the documentation ones."""
    text = "\n".join(
        path.read_text(encoding="utf-8") for path in sorted(SHOWCASE.rglob("*")) if path.is_file()
    )
    logins = set(re.findall(r'"as": "([^"]*)"', text))
    assert logins == {
        "arn:aws:iam::111122223333:user/platform-ops",
        "platform-ops@acme.example",
        "platform-ops",
        "oidc-platform-ops",
    }
    hosts = set(re.findall(r"https?://([a-z0-9.-]+)", text))
    assert all(
        host.endswith(
            (
                "acme.example",
                ".microsoft.com",
                ".azure.net",
                ".stripe.com",
                "postmarkapp.com",
                "sendgrid.com",
            )
        )
        for host in hosts
    ), hosts
    assert set(re.findall(r"(?<![\w-])\d{12}(?![\w-])", text)) == {"111122223333"}


# Ids that are Microsoft's, the same in every tenant, which the Entra join resolves by: Microsoft Graph's
# application id, and the ids of its Directory.Read.All and User.Read.All permissions.
MICROSOFT = {
    "00000003-0000-0000-c000-000000000000",
    "7ab1d382-f21e-4acd-a863-ba3e13f7da61",
    "df021288-bdef-4463-88db-98f22de89214",
}


def test_every_made_up_id_looks_made_up():
    """A GUID is deadbeef-..., an ARN's suffix is FAKEnn, and the AWS account is the documentation one."""
    text = "\n".join(
        path.read_text(encoding="utf-8") for path in sorted(SHOWCASE.rglob("*")) if path.is_file()
    )
    guids = set(re.findall(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}", text))
    assert {guid for guid in guids - MICROSOFT if not guid.startswith("deadbeef-")} == set()
    assert len(guids - MICROSOFT) >= 10
    suffixes = set(re.findall(r":secret:[^\s\"']+?-([A-Za-z0-9]{6})\b", text))
    assert suffixes and all(re.fullmatch(r"FAKE\d\d", suffix) for suffix in suffixes), suffixes
    assert set(re.findall(r"arn:aws:[a-z-]+:[a-z0-9-]*:(\d+):", text)) == {"111122223333"}
