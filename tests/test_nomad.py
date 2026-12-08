"""Tests for the HashiCorp Nomad jobspec HCL/HCL2 reader (`readers/nomad.py`)."""

from __future__ import annotations

from pathlib import Path

from conftest import edges, node_ids, write_tree
from test_invariants import check as check_invariants

from keylineage.copies import load as load_copies
from keylineage.diagram import markdown as diagram_markdown
from keylineage.model import Facts
from keylineage.naming.plan import build_entries_plan
from keylineage.naming.policy import load_policy_bytes
from keylineage.readers import nomad
from keylineage.report import explain, summary
from keylineage.scan import scan
from keylineage.ui import page as ui_page
from keylineage.whouses import render as render_who_uses
from keylineage.whouses import resolve as resolve_who_uses
from keylineage.whouses import who_uses


def test_nomad_job_group_task_templates_env_and_nomad_vars(tmp_path: Path):
    root = write_tree(
        tmp_path,
        {
            "jobs/api.nomad.hcl": """\
variable "datacenter_ns" {
  default = "prod-ns"
}

locals {
  job_ns = var.datacenter_ns
}

job "payments-api" {
  namespace = local.job_ns

  vault {
    policies  = ["payments-base"]
    namespace = "finance/"
    role      = "payments-role"
  }

  group "web" {
    vault {
      policies = ["payments-web"]
    }

    task "server" {
      env {
        LOG_LEVEL = "info"
        EMPTY_VAL = ""
        DYN_PORT  = "${NOMAD_PORT_http}"
        SOPS_SKIP = "ENC[AES256_GCM,data:aaaa,type:str]"
      }

      template {
        env         = true
        destination = "secrets/app.env"
        data        = <<EOH
{{- with secret "secret/data/payments/stripe" -}}
STRIPE_API_KEY={{ .Data.data.secret_key }}
{{- end -}}
{{- with nomadVar "nomad/jobs/payments-api" -}}
WEBHOOK_SECRET={{ .webhook_secret }}
{{- end -}}
EOH
      }

      template {
        destination = "local/config.json"
        data        = <<EOH
{{- with secret "secret/data/payments/tls" -}}
{"cert": "{{ .Data.data.cert }}"}
{{- end -}}
EOH
      }

      template {
        env         = true
        source      = "templates/db.env.tmpl"
        destination = "secrets/db.env"
      }
    }
  }

  task "standalone-worker" {
    template {
      env         = true
      destination = "secrets/worker.env"
      data        = "{{ $nv := nomadVar \\"nomad/jobs/worker\\" }}WORKER_TOKEN={{ index $nv \\"api-token\\" }}"
    }
  }
}
""",
            "jobs/templates/db.env.tmpl": """\
{{- with secret "secret/data/payments/db" -}}
DB_PASSWORD={{ .Data.data.password }}
{{- end -}}
""",
            "app.py": """\
import os

stripe_k = os.environ["STRIPE_API_KEY"]
webhook_k = os.environ["WEBHOOK_SECRET"]
db_pw = os.environ["DB_PASSWORD"]
worker_tok = os.environ["WORKER_TOKEN"]
log_lvl = os.environ["LOG_LEVEL"]
""",
        },
    )
    doc = scan(root)
    check_invariants(doc, root)

    tasks = node_ids(doc, "nomad-task")
    assert "nomad-task:.:[prod-ns]payments-api/web/server" in tasks
    assert "nomad-task:.:[prod-ns]payments-api/_/standalone-worker" in tasks

    bound = {(e["src"], e["dst"]) for e in edges(doc, "bound-to")}
    assert ("env:.:STRIPE_API_KEY", "vault:secret/data/payments/stripe#secret_key") in bound
    assert (
        "env:.:WEBHOOK_SECRET",
        "external:.:nomad-variables/nomad:nomad/jobs/payments-api#webhook_secret",
    ) in bound
    assert ("env:.:DB_PASSWORD", "vault:secret/data/payments/db#password") in bound
    assert (
        "env:.:WORKER_TOKEN",
        "external:.:nomad-variables/nomad:nomad/jobs/worker#api-token",
    ) in bound

    # Non-env template (`env = false` / omitted) attaches unnamed mention to nomad-task, NOT file:jobs/api.nomad.hcl!
    tls_mentions = [
        e for e in edges(doc, "mentions") if e["dst"] == "vault:secret/data/payments/tls#cert"
    ]
    assert len(tls_mentions) == 1
    assert tls_mentions[0]["src"] == "nomad-task:.:[prod-ns]payments-api/web/server"
    assert tls_mentions[0]["name"] == ""
    assert tls_mentions[0]["attrs"]["policies"] == "payments-web"
    assert tls_mentions[0]["attrs"]["namespace"] == "finance"
    assert tls_mentions[0]["attrs"]["role"] == "payments-role"

    # Cross-file source template emits `renders` from nomad-task to file:jobs/templates/db.env.tmpl.
    renders = edges(doc, "renders")
    assert len(renders) == 1
    assert renders[0]["src"] == "nomad-task:.:[prod-ns]payments-api/web/server"
    assert renders[0]["dst"] == "file:jobs/templates/db.env.tmpl"

    # Summary, explain, who-uses, UI, and diagram all include Nomad task workloads cleanly.
    sum_text = summary(doc)
    assert "Workloads" in sum_text
    assert "nomad-task:.:[prod-ns]payments-api/web/server" in sum_text
    exp = explain(doc, "payments-api/web/server")
    assert exp is not None and "(nomad-task)" in exp
    entry_id = resolve_who_uses(doc, "payments/stripe#secret_key")
    wu_text = render_who_uses(who_uses(doc, entry_id))
    assert "env:.:STRIPE_API_KEY" in wu_text
    html = ui_page(doc)
    assert "Nomad task" in html
    md = diagram_markdown(doc)
    assert "Nomad task payments-api/web/server" in md


def test_nomad_multiple_task_bindings_and_unresolved_cases(tmp_path: Path):
    root = write_tree(
        tmp_path,
        {
            "multi.nomad": """\
variable "" {
  default = "ignored"
}

variable "no_default" {}

locals {
  computed = "${env.DYNAMIC}"
}

job "${BAD_JOB}" {
}

job "svc" {
  namespace = "${DYN_JOB_NS}"

  vault {
    namespace = "${DYN_VAULT_NS}"
    policies  = ["ok-pol", "${DYN_POL}"]
    role      = "${DYN_ROLE}"
  }

  group "${BAD_GROUP}" {
  }

  group "g" {
    task "${BAD_TASK}" {
    }

    task "t1" {
      template {
        env         = "${DYN_BOOL}"
        data        = "{{ with secret \\"secret/data/a\\" }}SHARED_KEY={{ .Data.data.k }}{{ end }}"
      }

      template {
        env         = false
        destination = "${DYN_DEST}"
        data        = "x"
      }

      template {
        left_delimiter = "${BAD_DELIM}"
        data           = "x"
      }

      template {
        data = file("dyn.tmpl")
      }

      template {
        source = "${DYN_SRC}"
      }

      template {
        source = "missing.tmpl"
      }

      template {
      }
    }

    task "t2" {
      template {
        env         = true
        destination = "secrets/b.env"
        data        = "{{ with secret \\"secret/data/b\\" }}SHARED_KEY={{ .Data.data.k }}{{ end }}"
      }

      template {
        env  = false
        data = "{{ with nomadVar $dyn }}X={{ .k }}{{ end }}{{ $v := nomadVar $dyn2 }}{{ $u := nomadVar \\"nomad/jobs/unused\\" }}"
      }
    }
  }
}
""",
            "broken.nomad": """\
job "broken" {
  group "g" {
    task "t" {
""",
            "app.py": """\
import os
k = os.environ["SHARED_KEY"]
""",
        },
    )
    doc = scan(root)
    check_invariants(doc, root)

    reasons = {u["reason"] for u in doc["unresolved"]}
    assert "job name is computed, missing, or not plain" in reasons
    assert "job namespace is computed or not plain" in reasons
    assert "the Vault namespace is computed or not plain" in reasons
    assert "vault policies list contains computed or non-plain names" in reasons
    assert "vault role is computed or not plain" in reasons
    assert "group name is computed, missing, or not plain" in reasons
    assert "task name is computed, missing, or not plain" in reasons
    assert "template env attribute is computed" in reasons
    assert "the template destination path is computed or not plain" in reasons
    assert "template delimiter is computed or empty" in reasons
    assert "template data is computed" in reasons
    assert "the template source path is computed or empty" in reasons
    assert "the template source file is not in the scanned tree" in reasons
    assert "a template block states neither source nor data" in reasons

    # t1 had computed `env = "${DYN_BOOL}"` so t1 skipped binding; only t2 bound SHARED_KEY!
    bound = [e for e in edges(doc, "bound-to") if e["src"] == "env:.:SHARED_KEY"]
    assert len(bound) == 1
    assert bound[0]["dst"] == "vault:secret/data/b#k"
    assert "external:.:nomad-variables/nomad:nomad/jobs/unused" in node_ids(doc, "external")
    assert any(
        n["file"] == "broken.nomad" and n["kind"] == "hcl-partly-parsed" for n in doc["notes"]
    )


def test_nomad_multi_task_disagreement_where_and_naming_plan(tmp_path: Path):
    policy_toml = '[naming]\n[naming.schemas.stripe]\nsegments = ["provider", "project", "role"]\n'
    policy = load_policy_bytes(policy_toml.encode())
    root = write_tree(
        tmp_path,
        {
            "copies.toml": """\
[copies]
stripe = [
  "vault:[secret]pay/stripe#legacy",
  "vault:[secret]pay/stripe#STRIPE__PAY__PROJECT_EDITOR",
]
""",
            "job.nomad": """\
job "pay" {
  group "g" {
    task "a" {
      template {
        env  = true
        data = <<EOH
{{- with secret "secret/data/pay/stripe" -}}
PAY_KEY={{ .Data.data.legacy }}
{{- end -}}
EOH
      }
    }
    task "b" {
      template {
        env  = true
        data = <<EOH
{{- with secret "secret/data/pay/other" -}}
PAY_KEY={{ .Data.data.other }}
{{- end -}}
EOH
      }
    }
  }
}
""",
            "app.py": """\
import os
x = os.environ["PAY_KEY"]
""",
        },
    )
    copies_doc = load_copies(str(Path(root) / "copies.toml"))
    doc = scan(root, copies=copies_doc)
    bound_wheres = {e["attrs"].get("where") for e in edges(doc, "bound-to")}
    assert "nomad-task:.:pay/g/a" in bound_wheres
    assert "nomad-task:.:pay/g/b" in bound_wheres

    plan = build_entries_plan(root, policy, policy_toml, "stripe", copies=copies_doc)
    assert len(plan.entries) == 1
    assert plan.files[0].spans[0].old_text == "legacy"
    assert plan.files[0].spans[0].new_text == "STRIPE__PAY__PROJECT_EDITOR"

    # Empty file fast path, vault without policies, bad env name, $ variable default, and source+data conflict.
    f = Facts()
    nomad.read("empty.nomad", "   \n", ".", f)
    assert not f.nodes

    nomad_extra = """\
variable "dyn_str" {
  default = "$RUNTIME_VAR"
}
job "extra" {
  vault {
    role = "only-role"
  }
  group "g" {
    task "t" {
      env {
        bad-key   = "skip"
        FROM_VAR  = var.dyn_str
      }
      template {
        source = "a.tmpl"
        data   = "b"
      }
    }
  }
}
"""
    nomad.read("extra.nomad", nomad_extra, ".", f)
    assert any("both source and data" in u.reason for u in f.unresolved)
    assert any(p.name == "FROM_VAR" and p.how == "handed-in" for p in f.places)


def test_nomad_non_env_template_does_not_bind_env_vars():
    f = Facts()
    job = """\
job "j" {
  group "g" {
    task "t" {
      template {
        env         = false
        destination = "local/app.cfg"
        data        = <<EOH
{{- with secret "secret/data/app/cfg" -}}
API_KEY={{ .Data.data.key }}
{{- end -}}
EOH
      }
    }
  }
}
"""
    nomad.read("j.nomad.hcl", job, ".", f)
    assert all(edge.name == "" for edge in f.edges if edge.kind == "mentions")
