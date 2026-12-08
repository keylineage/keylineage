"""Tests for the Vault Agent and Consul Template HCL reader (`readers/vault_agent.py`)."""

from __future__ import annotations

from pathlib import Path

from conftest import edges, node_ids, write_tree
from test_invariants import check as check_invariants

from keylineage.audit import audit
from keylineage.copies import load as load_copies
from keylineage.lines import LineIndex
from keylineage.model import Edge, Evidence, Facts, file_node, vault_path
from keylineage.naming.plan import build_entries_plan
from keylineage.naming.policy import load_policy_bytes
from keylineage.readers import vault_agent, vault_template
from keylineage.scan import scan, to_json


def test_vault_agent_inline_and_source_templates_end_to_end(tmp_path: Path):
    root = write_tree(
        tmp_path,
        {
            "vault-agent.hcl": """\
vault {
  address   = "https://vault.prod.internal:8200"
  namespace = "payments/"
}

exec {
  command = ["/app/server"]
}

template {
  source      = "./templates/app.env.ctmpl"
  destination = "/vault/secrets/app.env"
  exec {
    command = ["reload.sh"]
    env {
      custom = ["LOG_LEVEL=info", "EMPTY_CFG=", "DYN_CFG=${ENV}", "ENC_CFG=ENC[AES256_GCM,data:abc,type:str]", "NO_EQUALS", "1BAD=x"]
    }
  }
}

template {
  destination = "/vault/secrets/inline.env"
  contents    = <<EOH
{{- with secret "secret/data/payments/stripe" -}}
STRIPE_SECRET_KEY={{ .Data.data.api_key }}
{{- end -}}
EOH
}

env_template "DB_PASSWORD" {
  contents = "{{ with secret \\"secret/data/payments/db\\" }}{{ .Data.data.password }}{{ end }}"
}

env_template "PLAIN_ENV" {
  contents = "us-east-1"
}

env_template "EMPTY_ENV" {
  contents = ""
}

env_template "INTERP_ENV" {
  contents = <<EOF
$RUNTIME_REGION
EOF
}
""",
            "templates/app.env.ctmpl": """\
{{- with secret "secret/data/payments/jwt" -}}
JWT_SECRET={{ .Data.data.signing_key }}
{{- end -}}
""",
            "app.py": """\
import os

stripe_key = os.environ["STRIPE_SECRET_KEY"]
db_pw = os.environ["DB_PASSWORD"]
jwt_key = os.environ["JWT_SECRET"]
plain_env = os.environ["PLAIN_ENV"]
log_lvl = os.environ["LOG_LEVEL"]
""",
        },
    )
    doc = scan(root)
    check_invariants(doc, root)

    bound = {(e["src"], e["dst"]) for e in edges(doc, "bound-to")}
    assert ("env:.:STRIPE_SECRET_KEY", "vault:secret/data/payments/stripe#api_key") in bound
    assert ("env:.:DB_PASSWORD", "vault:secret/data/payments/db#password") in bound
    assert ("env:.:JWT_SECRET", "vault:secret/data/payments/jwt#signing_key") in bound

    renders = edges(doc, "renders")
    assert len(renders) == 1
    assert renders[0]["src"] == "file:vault-agent.hcl"
    assert renders[0]["dst"] == "file:templates/app.env.ctmpl"
    assert renders[0]["attrs"] == {
        "destination": "/vault/secrets/app.env",
        "namespace": "payments",
        "server": "https://vault.prod.internal:8200",
    }

    # Standalone unscoped vault_template edges on templates/app.env.ctmpl were replaced by scoped ones.
    ctmpl_mentions = [
        e for e in edges(doc, "mentions") if e["src"] == "file:templates/app.env.ctmpl"
    ]
    assert len(ctmpl_mentions) == 1
    assert ctmpl_mentions[0]["attrs"]["namespace"] == "payments"

    # env_template with supervisor exec records exec="yes".
    env_tmpl_mentions = [
        e for e in edges(doc, "mentions") if e["dst"] == "vault:secret/data/payments/db#password"
    ]
    assert env_tmpl_mentions[0]["attrs"]["exec"] == "yes"

    # Plain and exec.env.custom places link to env reads.
    set_in = {(e["src"], e["dst"], e["attrs"].get("how")) for e in edges(doc, "set-in")}
    assert ("env:.:PLAIN_ENV", "file:vault-agent.hcl", "literal") in set_in
    assert ("env:.:LOG_LEVEL", "file:vault-agent.hcl", "literal") in set_in
    assert doc["unresolved"] == []


def test_vault_agent_probe_namespace_join_and_mismatch(tmp_path: Path):
    root = write_tree(
        tmp_path,
        {
            "agent.hcl": """\
vault {
  address   = "https://vault.example.com:8200"
  namespace = "team-a"
}
template {
  destination = "/vault/secrets/app.env"
  contents    = <<EOF
{{ with secret "secret/data/app" }}API_KEY={{ .Data.data.key }}{{ end }}
EOF
}
""",
        },
    )
    wrong_ns_probe = {
        "keylineage": "probe",
        "kind": "vault-kv",
        "server": "https://vault.example.com:8200",
        "namespace": "team-b",
        "complete": True,
        "finished_at": "2026-01-01T00:00:00Z",
        "mounts": [
            {
                "mount": "secret",
                "version": "2",
                "folders": [{"path": "", "outcome": "listed", "asked_at": "2026-01-01T00:00:00Z"}],
                "secrets": [{"path": "app", "updated_at": "2026-01-01T00:00:00Z"}],
            }
        ],
    }
    doc_mismatch = scan(root, probes=[wrong_ns_probe])
    assert any(g["kind"] == "not-probed" and "team-a" in g["detail"] for g in doc_mismatch["gaps"])

    matching_probe = dict(wrong_ns_probe, namespace="team-a")
    doc_match = scan(root, probes=[matching_probe])
    assert not any(g["kind"] == "not-probed" for g in doc_match["gaps"])
    assert any(
        e["kind"] == "in-secret" and e["src"] == "vault:secret/data/app#key"
        for e in doc_match["edges"]
    )


def test_vault_agent_custom_delimiters_escapes_and_whole_secret_vars(tmp_path: Path):
    root = write_tree(
        tmp_path,
        {
            "consul-template.hcl": r"""
vault {
  address   = "http://127.0.0.1:8200"
  token     = "hvs.SUPER_SECRET_INLINE_TOKEN_DO_NOT_LEAK"
}

template {
  left_delimiter  = "[["
  right_delimiter = "]]"
  destination     = "/etc/app/config.json"
  contents        = "[[ $cert := secret \"pki/issue/web\" ]]\n{\"ca\": \"[[ $cert.Data.issuing_ca ]]\", \"tab\": \"\t\", \"cr\": \"\r\", \"bs\": \"\\\\\", \"uni\": \"\\u0041\"}"
}

env_template "WHOLE_ONLY" {
  contents = "{{ $s := secret `secret/data/only` }}plain"
}
""",
        },
    )
    doc = scan(root)
    raw = to_json(doc)
    assert "SUPER_SECRET_INLINE_TOKEN_DO_NOT_LEAK" not in raw
    assert any(
        u["reader"] == "vault.agent-config" and "inline Vault token" in u["reason"]
        for u in doc["unresolved"]
    )
    assert "vault:pki/issue/web#issuing_ca" in node_ids(doc, "vault")
    assert "vault:secret/data/only" in node_ids(doc, "vault")


def test_vault_agent_unresolved_and_partly_parsed_edges(tmp_path: Path):
    root = write_tree(
        tmp_path,
        {
            "dynamic-agent.hcl": """\
vault {
  address   = "${VAULT_ADDR}"
  namespace = "${VAULT_NS}"
}

template {
  source      = "${TEMPLATE_PATH}"
  destination = "${DEST_PATH}"
}

template {
  source      = "../escape.ctmpl"
  destination = "/vault/secrets/escape.env"
}

template {
  source      = "/abs/path.ctmpl"
  destination = "/vault/secrets/abs.env"
}

template {
  contents = file("dynamic.ctmpl")
}

template {
}

template {
  left_delimiter = "${LEFT_DELIM}"
  contents       = "x"
}

env_template "${BAD_LABEL}" {
  contents = "x"
}

env_template "123_INVALID" {
  contents = "x"
}

env_template "COMPUTED_BODY" {
  contents = "${var.body}"
}

env_template "DELIM_ERR" {
  right_delimiter = "${RIGHT_DELIM}"
  contents        = "x"
}

env_template "DYN_SECRET" {
  contents = "{{ with secret $dyn }}{{ .Data.data.k }}{{ end }}"
}
""",
            "broken-agent.hcl": """\
vault {
  address = "https://vault.example.com"
template {
  contents = "{{ with secret \\"secret/data/partial\\" }}PARTIAL_KEY={{ .Data.data.k }}{{ end }}"
""",
        },
    )
    probe = {
        "keylineage": "probe",
        "kind": "vault-kv",
        "server": "https://vault.example.com",
        "complete": True,
        "finished_at": "2026-01-01T00:00:00Z",
        "mounts": [
            {
                "mount": "secret",
                "version": "2",
                "folders": [{"path": "", "outcome": "listed", "asked_at": "2026-01-01T00:00:00Z"}],
                "secrets": [{"path": "unreferenced", "updated_at": "2026-01-01T00:00:00Z"}],
            }
        ],
    }
    doc_no_probe = scan(root)
    check_invariants(doc_no_probe, root)
    doc = scan(root, probes=[probe])

    reasons = {u["reason"] for u in doc["unresolved"]}
    assert "the Vault server address is computed or not plain" in reasons
    assert "the Vault namespace is computed or not plain" in reasons
    assert "the template destination path is computed or not plain" in reasons
    assert "the template source path is computed or empty" in reasons
    assert "the template source file is not in the scanned tree" in reasons
    assert "template contents is computed" in reasons
    assert "a template block states neither source nor contents" in reasons
    assert "template delimiter is computed or empty" in reasons
    assert "env_template variable name is computed, missing, or invalid" in reasons
    assert "env_template contents is missing or computed" in reasons

    # Syntax error in broken-agent.hcl records hcl-partly-parsed and downgrades dead probe entry to file-not-read.
    assert any(
        n["file"] == "broken-agent.hcl" and n["kind"] == "hcl-partly-parsed" for n in doc["notes"]
    )
    assert any(
        g["kind"] == "file-not-read" and g.get("was") == "no-reference-read" for g in doc["gaps"]
    )
    assert "not read:" in audit(doc)


def test_vault_agent_hcl_helpers_and_non_candidates():
    assert not vault_agent.is_candidate("main.tf", 'template { source = "a" }')
    assert not vault_agent.is_candidate("job.nomad", 'template { source = "a" }')
    assert not vault_agent.is_candidate("README.md", 'template { source = "a" }')
    assert not vault_agent.is_candidate("plain.hcl", 'setting = "value"\n')

    facts = Facts()
    # Candidate keyword in comment only -> read() returns False (unclaimed).
    assert not vault_agent.read("comment.hcl", '# template block example\nx = "1"\n', ".", facts)

    # HCL helper edge cases: None expr, boolean literals, tuple with computed/non-string items, identifier labels.
    assert vault_agent.hcl_string(b"", None) == (None, False)
    assert vault_agent.hcl_template_body(b"", None) == (None, 0, 0)
    assert vault_agent.hcl_bool(b"", None) is False
    assert vault_agent.hcl_string_list(b"", None) == ([], False)
    assert vault_agent.hcl_body_items(b"", None) == ({}, [])

    sample = b"""
block ident_label "" {
  flag_yes = true
  flag_no  = false
  flag_bad = "not-bool"
  arr      = ["ok", "${interp}", 123]
  not_arr  = "scalar"
  sym_ref  = var.known
  sym_miss = var.unknown
  num_lit  = 42
  indented = <<-EOF
    hello
    EOF
}
"""
    tree = vault_agent.Parser(vault_agent._HCL).parse(sample)
    _, blocks = vault_agent.hcl_body_items(sample, tree.root_node.named_children[0])
    assert len(blocks) == 1
    kind, labels, _, body = blocks[0]
    assert kind == "block"
    assert list(labels) == ["ident_label", ""]
    attrs_map, _ = vault_agent.hcl_body_items(sample, body)
    assert vault_agent.hcl_bool(sample, attrs_map["flag_yes"]) is True
    assert vault_agent.hcl_bool(sample, attrs_map["flag_no"]) is False
    assert vault_agent.hcl_bool(sample, attrs_map["flag_bad"]) is None
    vals, dynamic = vault_agent.hcl_string_list(sample, attrs_map["arr"])
    assert vals == ["ok", "123"] and dynamic is True
    assert vault_agent.hcl_string_list(sample, attrs_map["not_arr"]) == ([], True)
    assert vault_agent.hcl_string(sample, attrs_map["sym_ref"], {"var.known": "resolved"}) == (
        "resolved",
        True,
    )
    assert vault_agent.hcl_string(sample, attrs_map["sym_miss"], {}) == (None, True)
    assert vault_agent.hcl_string(sample, attrs_map["num_lit"]) == ("42", True)
    body_text, offset, fixed = vault_agent.hcl_template_body(sample, attrs_map["indented"])
    assert body_text is not None and "hello" in body_text and offset > 0 and fixed == 0


def test_vault_agent_exec_without_custom_and_naming_entries_plan(tmp_path: Path):
    policy_toml = '[naming]\n[naming.schemas.openai]\nsegments = ["provider", "project", "role"]\n'
    policy = load_policy_bytes(policy_toml.encode())
    root = write_tree(
        tmp_path,
        {
            "copies.toml": """\
[copies]
openai = [
  "vault:[secret]ml/app#old_key",
  "vault:[secret]ml/app#OPENAI__BILLING__PROJECT_EDITOR",
]
""",
            "vault-agent.hcl": """\
template {
  destination = "/vault/secrets/app.env"
  exec {
    command = ["reload"]
    env {
    }
  }
  contents = <<EOF
{{- with secret "secret/data/ml/app" -}}
API_KEY={{ .Data.data.old_key }}
{{- end -}}
EOF
}
""",
        },
    )
    copies_doc = load_copies(str(Path(root) / "copies.toml"))
    plan = build_entries_plan(root, policy, policy_toml, "openai", copies=copies_doc)
    assert len(plan.entries) == 1
    assert plan.files[0].spans[0].old_text == "old_key"
    assert plan.files[0].spans[0].new_text == "OPENAI__BILLING__PROJECT_EDITOR"


def test_vault_template_forced_mode_and_unscoped_drop_preservation():
    facts = Facts()
    # Forced env mode with secret read binds forced_env directly.
    tmpl = '{{ with secret "secret/data/app" }}{{ .Data.data.token }}{{ end }}'
    vault_template.read_block(
        "agent.hcl",
        tmpl,
        LineIndex(tmpl),
        facts,
        env_mode="forced",
        forced_env="FORCED_TOKEN",
        emit_block_unresolved=True,
    )
    assert any(e.name == "FORCED_TOKEN" for e in facts.edges)

    # Dynamic block secret with emit_block_unresolved=True records Unresolved.
    dyn = "{{ with secret $dyn }}{{ .Data.data.token }}{{ end }}"
    vault_template.read_block(
        "agent.hcl",
        dyn,
        LineIndex(dyn),
        facts,
        emit_block_unresolved=True,
    )
    assert len(facts.unresolved) == 1

    # Braces without `secret` / `nomadVar` fast-exit; forced whole-secret block; unbound whole-secret block.
    no_sec = "{{ .Plain }}"
    vault_template.read_block("agent.hcl", no_sec, LineIndex(no_sec), facts)
    whole_forced = '{{ with secret "secret/data/whole-forced" }}static{{ end }}'
    vault_template.read_block(
        "agent.hcl",
        whole_forced,
        LineIndex(whole_forced),
        facts,
        env_mode="forced",
        forced_env="WHOLE_FORCED",
    )
    assert any(e.name == "WHOLE_FORCED" for e in facts.edges)
    whole_none = '{{ with secret "secret/data/whole-none" }}static{{ end }}'
    vault_template.read_block(
        "agent.hcl",
        whole_none,
        LineIndex(whole_none),
        facts,
        env_mode="none",
    )
    assert "vault:secret/data/whole-none" in facts.nodes

    # Cover remaining HCL AST & Vault Agent edge cases: comments, null/object literals, non-var ref,
    # vault without address, foreign template block, non-exec subblocks, source+contents conflict,
    # unclosed heredoc, and _drop_unscoped_template_edges preserving non-standalone evidence.
    extra_hcl = """\
# top comment
vault {
  namespace = "only-ns"
}
exec {
  other_sub {}
}
template {
  foreign_attr = "ignored"
}
template {
  source   = "both.ctmpl"
  contents = "both"
}
template {
  wait {
    min = "2s"
  }
  contents = "plain"
}
"""
    f2 = Facts()
    assert vault_agent.read("extra.hcl", extra_hcl, ".", f2)
    assert any("both source and contents" in u.reason for u in f2.unresolved)

    misc_hcl = b"""\
a = null
b = { k = "v" }
c = data.other
d = <<EOF
"""
    m_root = vault_agent.Parser(vault_agent._HCL).parse(misc_hcl).root_node
    m_attrs, _ = vault_agent.hcl_body_items(misc_hcl, m_root.named_children[0])
    assert vault_agent.hcl_string(misc_hcl, m_attrs["a"]) == (None, True)
    assert vault_agent.hcl_string_list(misc_hcl, m_attrs["b"]) == ([], True)
    assert vault_agent.hcl_string(misc_hcl, m_attrs["c"], {}) == (None, True)
    if "d" in m_attrs:
        assert vault_agent.hcl_template_body(misc_hcl, m_attrs["d"]) == ("", 4, 0)

    # Non-attribute/non-block child (ERROR) skipped cleanly by hcl_body_items.
    err_root = vault_agent.Parser(vault_agent._HCL).parse(b"123\n").root_node
    assert vault_agent.hcl_body_items(b"123\n", err_root) == ({}, [])

    f4 = Facts()
    src_f = f4.node(file_node("t.ctmpl"))
    dst_v = f4.node(vault_path("secret/data/shared"))
    shared_edge = Edge(src_f, dst_v, "mentions", "", ())
    f4.edge(shared_edge, Evidence("t.ctmpl", 1, vault_template.READER_TEMPLATE, "a"))
    f4.edge(shared_edge, Evidence("t.ctmpl", 2, "other.reader", "b"))
    vault_agent._drop_unscoped_template_edges(f4, "t.ctmpl")
    assert len(f4.edges[shared_edge]) == 1


def test_vault_agent_skips_terraform_and_nomad_files():
    tf_text = 'template {\n  source = "a.ctmpl"\n  destination = "/tmp/a"\n}\n'
    assert not vault_agent.is_candidate("main.tf", tf_text)
    assert not vault_agent.is_candidate("jobs/api.nomad.hcl", tf_text)
    assert vault_agent.is_candidate("agent.hcl", tf_text)
