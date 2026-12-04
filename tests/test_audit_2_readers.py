"""The second audit of 2026-11-29, batch 7: the readers' smaller forms (L7, L8). Each test failed on main."""

from __future__ import annotations

import pytest
from conftest import write_tree
from test_vault import (
    probed,
    state,  # noqa: F401  (the stand-in Vault)
)

from keylineage.readers import java
from keylineage.readers.shell import _bundle
from keylineage.scan import scan, to_json
from keylineage.vault_probe import load


def sent(document: dict) -> set[tuple[str, str]]:
    return {(e["src"], e["dst"]) for e in document["edges"] if e["kind"] == "sent-to"}


@pytest.mark.parametrize(
    ("line", "name"),
    [
        (
            "curl --header=Authorization:Bearer$TOKEN https://api.example.com/x",
            "TOKEN",
        ),  # unquoted, the value after `=`
        ("curl -uuser:$TOKEN https://api.example.com/x", "TOKEN"),  # a login attached to -u
        (
            'curl -sH "Authorization: Bearer $TOKEN" https://api.example.com/x',
            "TOKEN",
        ),  # -s and -H bundled
        (
            'curl -sSLo out.txt -H "X-API-Key: $TOKEN" https://api.example.com/x',
            "TOKEN",
        ),  # -o's file is no URL
        (
            'curl -sH"X-API-Key: $TOKEN" https://api.example.com/x',
            "TOKEN",
        ),  # bundled, the value attached
    ],
)
def test_curl_s_short_options_combined_or_attached_are_read(tmp_path, line, name):
    document = scan(write_tree(tmp_path / "t", {"a.sh": f"#!/bin/sh\n{line}\n"}))
    assert sent(document) == {(f"env:.:{name}", "endpoint:GET:api.example.com/x")}


def test_a_word_of_short_options_that_take_no_value_is_no_option_with_one():

    assert (
        _bundle("-sSL") is None
        and _bundle("--header") is None
        and _bundle("-") is None
        and _bundle("-s=x") is None
    )
    assert (
        _bundle("-sH") == ("-H", "")
        and _bundle("-#o") == ("-o", "")
        and _bundle("-uuser:x") == ("-u", "user:x")
    )


def test_a_spring_default_s_own_placeholder_is_read_too(tmp_path):
    files = {
        "src/main/resources/application.properties": "api.key=${PRIMARY_KEY:${FALLBACK_KEY:${LAST_KEY}}}\nother=${UNCLOSED_KEY\n",
        "src/main/java/A.java": 'import org.springframework.beans.factory.annotation.Value;\nclass A {\n  @Value("${ONE_KEY:${TWO_KEY}}") String k;\n}\n',
    }
    document = scan(write_tree(tmp_path / "t", files))
    assert sorted(n["id"] for n in document["nodes"] if n["kind"] == "env") == [
        "env:.:FALLBACK_KEY",
        "env:.:LAST_KEY",
        "env:.:ONE_KEY",
        "env:.:PRIMARY_KEY",
        "env:.:TWO_KEY",
    ]


def test_spring_placeholders_are_parsed_by_their_braces():

    assert java.placeholders("x ${A} y ${B:${C}} ${} ${D:{x}}") == [
        ("A", 2),
        ("B", 9),
        ("C", 13),
        ("D", 23),
    ]
    assert java.placeholders("${A:${B") == [] and java.placeholders("${A:${B}", 0) == []
    deep = "${A0:" * 300 + "}" * 300
    assert len(java.placeholders(deep)) == java.MAX_DEPTH


@pytest.mark.parametrize(
    "imports", ['(\n\t. "fmt"\n\t. "os"\n)', '(\n\t. "os"\n\t. "fmt"\n)', '. "fmt"\nimport . "os"']
)
def test_several_go_dot_imports_hide_none_of_each_other(tmp_path, imports):
    document = scan(
        write_tree(
            tmp_path / "t",
            {
                "main.go": f'package main\nimport {imports}\nfunc main() {{ Println(Getenv("A_KEY")) }}\n'
            },
        )
    )
    assert [n["id"] for n in document["nodes"] if n["kind"] == "env"] == ["env:.:A_KEY"]


def test_python_headers_held_in_a_name_are_read_as_written_out(tmp_path):
    code = 'import os, requests\nh = {"X-API-Key": os.environ["H_KEY"]}\nrequests.get("https://api.example.com/x", headers=h)\n'
    code += 'g = {"Accept": "json"}\nrequests.get("https://api.example.com/y", headers=g)\nrequests.get("https://api.example.com/z", headers=unknown)\n'
    document = scan(write_tree(tmp_path / "t", {"a.py": code}))
    assert sent(document) == {("env:.:H_KEY", "endpoint:GET:api.example.com/x")}


def test_an_azure_secret_client_made_where_it_is_asked_is_read(tmp_path):
    code = (
        "from azure.keyvault.secrets import SecretClient\nfrom azure.identity import DefaultAzureCredential\n"
        'SecretClient(vault_url="https://kv-a.vault.azure.net", credential=DefaultAzureCredential()).get_secret("db-pass")\n'
        "other().get_secret('x')\n"
    )
    document = scan(write_tree(tmp_path / "t", {"a.py": code}))
    assert [(e["src"], e["dst"]) for e in document["edges"] if e["kind"] == "reads"] == [
        ("file:a.py", "azure-kv:kv-a/db-pass")
    ]


def mcp_edges(tmp_path, document: str) -> list[tuple]:
    graph = scan(write_tree(tmp_path / "t", {".mcp.json": document}))
    return sorted(
        (
            e["src"],
            e["kind"],
            e["dst"],
            (e.get("attrs") or {}).get("through", ""),
            tuple(x["line"] for x in e["evidence"]),
        )
        for e in graph["edges"]
    )


def test_an_mcp_header_that_expands_the_shell_s_own_name_is_no_key_written_out(tmp_path):
    doc = '{\n  "mcpServers": {\n    "s": {\n      "url": "https://mcp.example.com/x",\n      "headers": {"Authorization": "Bearer ${HOME}"}\n    }\n  }\n}\n'
    assert mcp_edges(tmp_path, doc) == []
    written = doc.replace("Bearer ${HOME}", "sk-live")  # a key written out is still one
    assert [(kind, dst) for _, kind, dst, _, _ in mcp_edges(tmp_path / "b", written)] == [
        ("value-in-code", "host:mcp.example.com")
    ]


def test_an_mcp_entry_s_place_is_its_key_s_line_and_its_words_are_bounded(tmp_path):
    doc = '{\n  "mcpServers": {\n    "a": {\n      "command": "K",\n      "args": ["--K"],\n      "env": {\n        "K\\u202e": "${TOKEN}"\n      }\n    }\n  }\n}\n'
    # The value written earlier than the key (in `args`): the key's own line is still the place.
    earlier = '{\n  "mcpServers": {\n    "a": {\n      "args": ["${TOKEN}"],\n      "env": {\n        "K": "${TOKEN}"\n      }\n    }\n  }\n}\n'
    assert [(through, lines) for _, _, _, through, lines in mcp_edges(tmp_path / "b", earlier)] == [
        ("mcp args", (4,)),
        ("mcp env K", (6,)),
    ]
    ((_src, _kind, dst, through, lines),) = mcp_edges(tmp_path, doc)
    assert (
        (dst, lines) == ("mcp-server:.:a", (7,)) and through == "mcp env K " and "‮" not in through
    )


@pytest.mark.parametrize(
    "url", ["https://ex ample.com/x", "https://a..b.com/x", "https://-a.com/x"]
)
def test_an_mcp_url_whose_host_is_no_name_sends_its_headers_to_the_server(tmp_path, url):
    doc = (
        '{"mcpServers": {"s": {"url": "'
        + url
        + '", "headers": {"Authorization": "Bearer ${TOKEN}"}}}}'
    )
    assert [dst for _, kind, dst, _, _ in mcp_edges(tmp_path, doc) if kind == "sent-to"] == [
        "mcp-server:.:s"
    ]


VAULT_DATA = 'data "azurerm_key_vault" "kv" {\n  name = "NAME"\n  resource_group_name = "rg"\n}\n'
SECRET_DATA = 'data "azurerm_key_vault_secret" "s" {\n  name = "db-pass"\n  key_vault_id = ID\n}\n'


def kv(tmp_path, text: str) -> tuple[list[str], list[str]]:
    graph = scan(write_tree(tmp_path / "t", {"main.tf": text}))
    return sorted(n["id"] for n in graph["nodes"] if n["id"].startswith("azure-kv:")), [
        u["reason"] for u in graph["unresolved"]
    ]


def test_a_key_vault_s_id_is_followed_through_locals(tmp_path):
    text = (
        VAULT_DATA.replace("NAME", "kv-prod")
        + "locals {\n  kv_id = data.azurerm_key_vault.kv.id\n  again = local.kv_id\n}\n"
        + SECRET_DATA.replace("ID", "local.again")
    )
    assert kv(tmp_path, text) == (["azure-kv:kv-prod/db-pass"], [])
    text = 'locals {\n  kv_id = "/subscriptions/x"\n}\n' + SECRET_DATA.replace("ID", "local.kv_id")
    assert kv(tmp_path / "b", text) == (
        [],
        ["key_vault_id is not a key vault's id written in this module"],
    )
    assert kv(tmp_path / "c", SECRET_DATA.replace("ID", "local.nowhere"))[0] == []


def test_a_key_vault_name_azure_would_not_take_is_no_node(tmp_path):
    text = VAULT_DATA.replace("NAME", "kv prod/../x") + SECRET_DATA.replace(
        "ID", "data.azurerm_key_vault.kv.id"
    )
    assert kv(tmp_path, text) == ([], ["the key vault's name is not one Azure takes"])


def k8s_edges(tmp_path, manifest: str) -> tuple[list[tuple[str, str, str]], list[str]]:
    graph = scan(write_tree(tmp_path / "t", {"s.yaml": manifest}))
    return sorted(
        (e["src"].rsplit("#", 1)[-1], e["kind"], e["dst"])
        for e in graph["edges"]
        if e["kind"] != "part-of"
    ), [u["reason"] for u in graph["unresolved"]]


SECRET = (
    "apiVersion: v1\nkind: Secret\nmetadata:\n  name: app\nANNOTATIONSstringData:\n  URL: VALUE\n"
)


def test_avp_s_bare_placeholders_inside_a_value_are_synced_from_the_secret_s_path(tmp_path):
    manifest = SECRET.replace(
        "ANNOTATIONS", "  annotations:\n    avp.kubernetes.io/path: secret/data/app\n"
    ).replace("VALUE", '"postgres://<user>:<password>@h/db"')
    assert k8s_edges(tmp_path, manifest) == (
        [
            ("URL", "synced-from", "avp:secret/data/app#password"),
            ("URL", "synced-from", "avp:secret/data/app#user"),
        ],
        [],
    )


def test_a_templated_avp_path_leaves_its_placeholders_unresolved_not_written_out(tmp_path):
    manifest = SECRET.replace(
        "ANNOTATIONS",
        '  annotations:\n    avp.kubernetes.io/path: "secret/data/{{ .Values.env }}/app"\n',
    ).replace("VALUE", "<pw>")
    assert k8s_edges(tmp_path, manifest) == (
        [],
        ["the avp.kubernetes.io/path is templated or not a path"],
    )
    # Without the annotation, a `<b>` in a value is text written in the file.
    assert k8s_edges(
        tmp_path / "b", SECRET.replace("ANNOTATIONS", "").replace("VALUE", '"a <b> tag"')
    )[0] == [("URL", "value-in-file", "file:s.yaml")]


ESO = (
    "apiVersion: external-secrets.io/v1beta1\nkind: SecretStore\nmetadata:\n  name: vs\nspec:\n  provider:\n    vault:\n"
    "      server: https://v\n      path: secret\n      version: v2\nNAMESPACE---\n"
    "apiVersion: external-secrets.io/v1beta1\nkind: ExternalSecret\nmetadata:\n  name: es\nspec:\n  secretStoreRef:\n    name: vs\n"
    "  target:\n    name: app\n  data:\n    - secretKey: pw\n      remoteRef:\n        key: app/db\n"
)


def test_a_secret_store_s_vault_namespace_is_kept_and_another_namespace_s_probe_does_not_join_it(
    tmp_path,
    state,  # noqa: F811
):

    record = tmp_path / "vault.json"
    record.write_text(to_json(probed(metadata=True)))
    probe = load(str(record))
    asked = probe["namespace"] or "the root one"
    root = write_tree(
        tmp_path / "t", {"s.yaml": ESO.replace("NAMESPACE", "      namespace: team-a\n")}
    )
    graph = scan(root, probes=[probe])
    (edge,) = [e for e in graph["edges"] if e["kind"] == "synced-from"]
    assert edge["attrs"]["namespace"] == "team-a"
    assert {
        "kind": "not-probed",
        "node": "vault:[secret]app/db",
        "detail": f"referenced; its store asks Vault namespace team-a, and the probe asked {asked}",
    } in graph["gaps"]
    # Asked in the namespace the probe asked in, or with none written, it is joined as before.
    for written, asked_in in (("      namespace: team-a\n", "team-a"), ("", probe["namespace"])):
        same = scan(
            write_tree(tmp_path / f"u{asked_in}", {"s.yaml": ESO.replace("NAMESPACE", written)}),
            probes=[probe | {"namespace": asked_in}],
        )
        assert not any(g["detail"].startswith("referenced; its store asks") for g in same["gaps"])
    templated = scan(
        write_tree(
            tmp_path / "v",
            {"s.yaml": ESO.replace("NAMESPACE", '      namespace: "{{ .Values.ns }}"\n')},
        )
    )
    assert "the store's namespace is templated" in [u["reason"] for u in templated["unresolved"]]


def test_an_mcp_key_written_otherwise_than_json_would_is_found_by_its_value(tmp_path):
    doc = '{\n  "mcpServers": {\n    "a": {\n      "command": "x",\n      "env": {\n        "Ké": "${TOKEN}"\n      }\n    }\n  }\n}\n'
    ((_, _, _, _, lines),) = mcp_edges(tmp_path, doc)
    assert lines == (6,)


def test_locals_that_name_each_other_are_followed_no_further_than_the_bound(tmp_path):
    text = "locals {\n  a = local.b\n  b = local.a\n}\n" + SECRET_DATA.replace("ID", "local.a")
    assert kv(tmp_path, text) == (
        [],
        ["key_vault_id is not a key vault's id written in this module"],
    )
