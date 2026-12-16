"""`rotate plan kubernetes-sync`, and `kubectl` as keylineage writes it: a few whole shapes, each naming its cluster and namespace.

The stand-ins (`fake_pinecone.py`) are real programs on the path: `pc` and `vault` for the rotation that
writes the new key, and `kubectl` for a cluster whose External Secrets Operator copies it into a Secret.
The new key is a planted string: no test may find it in anything keylineage prints or writes, and no
plan may ask the cluster for a Secret.
"""

from __future__ import annotations

import json
import os
import re
import stat
import sys
from dataclasses import replace
from pathlib import Path

import pytest
from fake_pinecone import NEW_VALUE, OLD, ORGANIZATION, PROJECT

from keylineage.cli import main
from keylineage.model import SCHEMA
from keylineage.rotate import kubectl, kubernetes, recipes
from keylineage.rotate import run as rotate_run
from keylineage.rotate.plan import Plan, PlanError, Step, from_document, render
from keylineage.tools import NEEDS

WHEN = "keylineage-20261204T120000Z"
SCOPE = ("kubectl", "--context=prod", "--namespace=ml")
ES = "externalsecrets.external-secrets.io/pinecone"


def plan_for(**more) -> Plan:
    options = {
        "context": "prod",
        "namespace": "ml",
        "external_secret": ["pinecone"],
        "workload": ["deployment/search"],
        "force_sync": WHEN,
    } | more
    return recipes.build("kubernetes-sync", "sync", options)


# --- The plan ------------------------------------------------------------------------------------------


def test_the_plan_reads_first_then_refreshes_and_waits_and_only_then_restarts():
    plan = plan_for(workload=["deployment/search", "StatefulSet/index"])
    assert (plan.recipe, plan.phase) == ("kubernetes-sync", "sync")
    assert [step.id for step in plan.steps] == [
        "context",
        "may-sync-1",
        "refreshes-1",
        "not-pinned-1",
        "synced-before-1",
        "may-restart-1",
        "may-list-1",
        "may-watch-1",
        "restartable-1",
        "may-restart-2",
        "may-list-2",
        "may-watch-2",
        "restartable-2",
        "sync-1",
        "synced-1",
        "ready-1",
        "restart-1",
        "rolled-out-1",
        "restart-2",
        "rolled-out-2",
    ]
    steps = {step.id: step for step in plan.steps}
    assert steps["context"].pipeline == (
        ("kubectl", "config", "get-contexts", "prod", "--output=name"),
    )
    assert steps["context"].expect == "prod"
    assert steps["may-sync-1"].pipeline == ((*SCOPE, "auth", "can-i", "patch", ES),)
    assert steps["may-restart-2"].pipeline == ((*SCOPE, "auth", "can-i", "patch", "statefulsets.apps/index"),)  # fmt: skip
    # `rollout status` lists and watches the workload: asked before any change, not found refused only after a restart.
    assert steps["may-list-2"].pipeline == ((*SCOPE, "auth", "can-i", "list", "statefulsets.apps/index"),)  # fmt: skip
    assert steps["may-watch-1"].pipeline == ((*SCOPE, "auth", "can-i", "watch", "deployments.apps/search"),)  # fmt: skip
    assert steps["may-list-2"].expect == steps["may-watch-1"].expect == "yes"
    assert steps["refreshes-1"].pipeline == ((*SCOPE, "get", ES, f"--output=jsonpath={kubectl.SYNC_STATE}"),)  # fmt: skip
    assert steps["synced-before-1"].capture == "synced_1"
    assert steps["sync-1"].pipeline == ((*SCOPE, "annotate", ES, f"force-sync={WHEN}", "--overwrite"),)  # fmt: skip
    assert steps["sync-1"].effect == "write"
    waited = steps["synced-1"]
    assert (waited.differs, waited.waits, waited.matches) == ("synced_1", 120, "")
    assert waited.pipeline == steps["synced-before-1"].pipeline == steps["ready-1"].pipeline
    assert waited.pipeline == ((*SCOPE, "get", ES, '--output=jsonpath={.status.syncedResourceVersion}/{.status.conditions[?(@.type=="Ready")].status}/{.status.conditions[?(@.type=="Ready")].reason}'),)  # fmt: skip
    # Once changed, it is a new version, Ready, SecretSynced: a failure stops here, with its reason.
    ready = steps["ready-1"]
    # A failure the operator's next try may mend is given 30 seconds.
    assert (ready.differs, ready.waits, ready.matches) == (
        "synced_1",
        30,
        "[^/]+/True/SecretSynced",
    )
    assert {s.id: s for s in plan_for(sync_timeout=10).steps}["ready-1"].waits == 10
    assert steps["not-pinned-1"].pipeline == ((*SCOPE, "get", ES, "--output=jsonpath={.spec.data[*].remoteRef.version}{.spec.dataFrom[*].extract.version}"),)  # fmt: skip
    assert steps["not-pinned-1"].expect == ""
    assert steps["restartable-1"].pipeline == ((*SCOPE, "get", "deployment/search", "--output=jsonpath={.spec.paused}"),)  # fmt: skip
    assert steps["restartable-2"].pipeline == ((*SCOPE, "get", "statefulset/index", "--output=jsonpath={.spec.updateStrategy.type}/{.spec.updateStrategy.rollingUpdate.partition}"),)  # fmt: skip
    assert steps["restartable-2"].matches == "(?:RollingUpdate)?/0?"
    assert steps["refreshes-1"].pipeline == ((*SCOPE, "get", ES, '--output=jsonpath={.spec.refreshPolicy}/{.spec.refreshInterval}/{.spec.target.creationPolicy}/{.status.conditions[?(@.type=="Ready")].status}'),)  # fmt: skip
    assert steps["restart-1"].pipeline == ((*SCOPE, "rollout", "restart", "deployment/search"),)
    assert steps["rolled-out-2"].pipeline == ((*SCOPE, "rollout", "status", "statefulset/index", "--timeout=60s"),)  # fmt: skip
    assert steps["rolled-out-2"].waits == 600
    # A refusal (Forbidden) also fails it, so it says only what holds either way.
    assert steps["rolled-out-1"].says == (
        "Wait up to 600 seconds for Deployment search to run on the new value. "
        "If this fails, do not retire the old key: check the rollout by hand"
    )
    assert dict(plan.inputs) == {
        "context": "prod",
        "external_secrets": "pinecone",
        "force_sync": WHEN,
        "namespace": "ml",
        "not_handled": "none",
        "proves": "that each ExternalSecret was refreshed from its store and wrote its Secret, not that the value is the new one: "
        "run it only after introduce wrote the new key to the store, server, namespace and region each SecretStore reads",
        "workloads": "Deployment/search, StatefulSet/index",
    }
    assert plan.document()["schema"] == "1.1"
    # Every command names its context and namespace, but the one that reads only the kubeconfig.
    for step in plan.steps[1:]:
        assert step.pipeline[0][:3] == SCOPE
    assert from_document(json.loads(json.dumps(plan.document()))) == plan
    rotate_run.checkable(plan)
    shown = render(plan)
    assert "    must not print what <<synced_1>> was\n    run again until it passes, for up to 120 seconds\n" in shown  # fmt: skip


def test_what_the_refresh_state_must_be_before_anything_changes():
    pattern = kubernetes.REFRESHES
    for refreshed in ("/1h//True", "Periodic/1h0m0s/Owner/True", "OnChange///True", "OnChange/0s/Merge/True", "/30s/Orphan/True", "Periodic/1m//True"):  # fmt: skip
        assert re.fullmatch(pattern, refreshed), refreshed
    # CreatedOnce and an interval of 0 never refresh again; the creation policy None writes no Secret.
    for not_refreshed in ("CreatedOnce/1h//True", "/0s//True", "Periodic/0//True", "///True", "/1h//False", "/1h//", "OnChange/1h//False", "/1h/None/True", "OnChange//None/True"):  # fmt: skip
        assert not re.fullmatch(pattern, not_refreshed), not_refreshed


@pytest.mark.parametrize(
    ("options", "said"),
    [
        ({"context": ""}, "context must be the name of a context in your kubeconfig"),
        ({"context": "-prod"}, "context must be the name"),
        ({"namespace": "ML"}, "namespace must be the name of a Kubernetes namespace"),
        ({"namespace": ""}, "namespace must be"),
        ({"external_secret": [], "workload": []}, "name the ExternalSecrets to refresh"),
        ({"external_secret": ["Bad_Name"]}, "Bad_Name is not the name of an object this plan changes"),
        ({"workload": ["deployment/-x"]}, "Deployment/-x is not the name of an object"),
        ({"workload": ["job/nightly"]}, "--workload job/nightly: name it KIND/NAME"),
        ({"workload": ["search"]}, "--workload search: name it KIND/NAME"),
        ({"force_sync": ""}, "force-sync must be keylineage-YYYYMMDDTHHMMSSZ"),
        ({"force_sync": "1"}, "force-sync must be"),
        ({"sync_timeout": 0}, "sync-timeout is a number of seconds from 1 to 3600"),
        ({"rollout_timeout": 3601}, "rollout-timeout is a number of seconds"),
        ({"rollout_timeout": True}, "rollout-timeout is a number of seconds"),
        ({"store": ["vault:[secret]ml/pinecone#api_key"]}, "kubernetes-sync writes to no store"),
        ({"external_secret": [f"e{n}" for n in range(8)], "workload": [f"deployment/w{n}" for n in range(2)]}, "8 ExternalSecrets and 2 workloads make 69 steps"),
        ({"external_secret": [f"e{n}" for n in range(7)], "workload": [f"deployment/w{n}" for n in range(3)]}, "7 ExternalSecrets and 3 workloads make 68 steps"),
        ({"external_secret": ["a"], "workload": [f"deployment/w{n}" for n in range(10)]}, "1 ExternalSecret and 10 workloads make 68 steps"),
        ({"external_secret": ["a"], "workload": [f"deployment/w{n}" for n in range(16)]}, "more than 64: make one plan for some of them, then another"),
        ({"external_secret": [f"e{n}" for n in range(10)], "workload": []}, "10 ExternalSecrets and 0 workloads make 71 steps"),
    ],
)  # fmt: skip
def test_what_is_not_a_name_or_a_number_it_takes_is_refused(options, said):
    with pytest.raises(PlanError, match=re.escape(said)):
        plan_for(**options)


@pytest.mark.parametrize(("secrets", "workloads", "steps"), [(7, 2, 62), (8, 1, 63), (1, 9, 62), (0, 10, 61), (9, 0, 64)])  # fmt: skip
def test_how_many_targets_one_plan_holds(secrets, workloads, steps):
    # One step, then seven for each ExternalSecret and six for each workload, as the docs say.
    plan = plan_for(external_secret=[f"e{n}" for n in range(secrets)], workload=[f"deployment/w{n}" for n in range(workloads)])  # fmt: skip
    assert len(plan.steps) == steps


def test_its_one_phase_is_sync_and_no_other_recipe_takes_it():
    with pytest.raises(PlanError, match="phase must be one of sync"):
        recipes.build("kubernetes-sync", "introduce", {"context": "prod"})
    with pytest.raises(PlanError, match="phase must be one of introduce, retire"):
        recipes.build("openai-api-key", "sync", {"project": "proj_1234", "old_key": "key_1234"})
    assert NEEDS["rotate kubernetes-sync"] == ("kubectl",)


def test_a_plan_with_no_workload_refreshes_only():
    plan = plan_for(workload=[])
    assert [step.id for step in plan.steps][-3:] == ["sync-1", "synced-1", "ready-1"]
    assert dict(plan.inputs)["workloads"] == "none"


def test_a_plan_with_no_external_secret_only_restarts_what_an_earlier_one_left():
    # After a rollout that failed, the workloads after it are restarted alone: no second refresh, no restart again.
    plan = plan_for(external_secret=[], workload=["statefulset/index"])
    assert [step.id for step in plan.steps] == ["context", "may-restart-1", "may-list-1", "may-watch-1", "restartable-1", "restart-1", "rolled-out-1"]  # fmt: skip
    assert dict(plan.inputs)["external_secrets"] == "none"
    # With no refresh in it, the restart brings no value it can call new.
    assert plan.steps[-1].says == (
        "Wait up to 600 seconds for StatefulSet index to run on the Secret as it is now. "
        "If this fails, do not retire the old key: check the rollout by hand"
    )
    assert (
        dict(plan.inputs)["proves"]
        == "nothing of a refresh: it only restarts. Run it only once a refresh has written the new key"
    )


# --- kubectl, as keylineage writes it --------------------------------------------------------------------


def test_each_command_kubectl_is_given_is_one_shape_and_a_check_runs_only_the_reads():
    plan = plan_for(workload=["deployment/search", "statefulset/index", "daemonset/agent"])
    for step in plan.steps:
        assert kubectl.refusal(step.pipeline[0]) == ""
        why = kubectl.read_refusal(step.pipeline[0])
        assert (why == "") == (step.effect == "read"), step.id
    assert kubectl.read_refusal((*SCOPE, "annotate", ES, f"force-sync={WHEN}", "--overwrite")) == (
        "kubectl annotate changes the cluster: a check runs only reads"
    )
    for wrong in (
        lambda: kubectl.field("prod", "ml", "secret", "pinecone", "{.data}"),
        lambda: kubectl.field("prod", "ml", kubectl.EXTERNAL_SECRET, "pinecone", "{.spec.data}"),
        lambda: kubectl.field("prod", "ml", "deployment", "x", kubectl.SYNCED),
        lambda: kubectl.can_patch("prod", "ml", "secrets", "pinecone"),
        lambda: kubectl.can_watch("prod", "ml", "watch", "secrets", "pinecone"),
        lambda: kubectl.can_watch("prod", "ml", "watch", kubectl.EXTERNAL_SECRET, "pinecone"),
        lambda: kubectl.can_watch("prod", "ml", "get", "deployments.apps", "search"),
        lambda: kubectl.force_sync("prod", "ml", "pinecone", "now"),
        lambda: kubectl.restart("prod", "ml", "Job", "x"),
        lambda: kubectl.restart("prod", "-n", "Deployment", "x"),
        lambda: kubectl.restart("prod", "ml", "Deployment", "--all"),
        lambda: kubectl.has_context("--kubeconfig=/tmp/k"),
    ):
        with pytest.raises(ValueError, match="not"):
            wrong()


@pytest.mark.parametrize(
    "command",
    [
        (*SCOPE, "get", "secret/pinecone-creds", "-o", "yaml"),  # a Secret's data
        (*SCOPE, "get", "secret", "pinecone-creds", "--output=json"),
        (*SCOPE, "get", "secret/pinecone-creds", "--output=jsonpath={.data.api-key}"),
        (*SCOPE, "get", ES, "--output=jsonpath={.data}"),
        (*SCOPE, "get", ES, "--output=jsonpath={.spec}"),
        (*SCOPE, "describe", "secret", "pinecone-creds"),
        (*SCOPE, "get", ES, f"--output=jsonpath={kubectl.SYNCED}", "--kubeconfig=/tmp/other"),  # another kubeconfig
        ("kubectl", "--kubeconfig=/tmp/other", "--context=prod", "--namespace=ml", "get", ES, f"--output=jsonpath={kubectl.SYNCED}"),
        (*SCOPE, "--server=https://evil.example.com", "get", ES, f"--output=jsonpath={kubectl.SYNCED}"),
        (*SCOPE, "--token=abc", "get", ES, f"--output=jsonpath={kubectl.SYNCED}"),
        (*SCOPE, "--as=system:admin", "rollout", "restart", "deployment/search"),
        (*SCOPE, "get", ES, "--output=jsonpath-file=/etc/passwd"),
        (*SCOPE, "get", ES, f"--output=jsonpath={kubectl.SYNCED}", "--watch", "--output-watch-events"),
        (*SCOPE, "exec", "deploy/search", "--", "env"),
        (*SCOPE, "cp", "search-0:/etc/secret", "/tmp/x"),
        (*SCOPE, "port-forward", "svc/search", "8080:80"),
        (*SCOPE, "proxy"),
        (*SCOPE, "apply", "-f", "/tmp/x.yaml"),
        (*SCOPE, "delete", ES),
        (*SCOPE, "annotate", ES, "other=1", "--overwrite"),
        (*SCOPE, "annotate", ES, f"force-sync={WHEN}", "--overwrite", "-f", "/tmp/x.yaml"),
        (*SCOPE, "rollout", "undo", "deployment/search"),
        (*SCOPE, "rollout", "status", "deployment/search"),  # a watch with no end
        (*SCOPE, "rollout", "status", "deployment/search", "--timeout=0"),  # zero is no end too
        (*SCOPE, "rollout", "status", "deployment/search", "--timeout=24h"),
        (*SCOPE, "auth", "can-i", "get", "secrets/pinecone-creds"),
        (*SCOPE, "auth", "can-i", "watch", "secrets/pinecone-creds"),
        (*SCOPE, "auth", "can-i", "list", ES),
        (*SCOPE, "auth", "can-i", "delete", "deployments.apps/search"),
        (*SCOPE, "secrets-dump", "pinecone-creds"),  # a plugin, `kubectl-secrets-dump` on the path
        ("kubectl", "--namespace=ml", "--context=prod", "rollout", "restart", "deployment/search"),
        ("kubectl", "rollout", "restart", "deployment/search"),  # the context selected
        ("kubectl", "--context=prod --kubeconfig=/tmp/k", "--namespace=ml", "rollout", "restart", "deployment/search"),
        ("kubectl", "--context=prod", "--namespace=ml --all-namespaces", "rollout", "restart", "deployment/search"),
        ("kubectl", "--context=prod", "rollout", "restart", "deployment/search"),
        ("kubectl", "config", "view", "--raw"),
        ("kubectl", "config", "get-contexts", "prod"),
        ("kubectl", "config", "use-context", "prod"),
        ("kubectl", "--context=prod", "--namespace=ML", "rollout", "restart", "deployment/search"),
        ("kubectl", "--context=prod", "--namespace=ml", "rollout", "restart", "deployment/Search"),
    ],
)  # fmt: skip
def test_a_kubectl_command_of_any_other_shape_is_refused(command):
    assert kubectl.refusal(command) == "it is not a kubectl command as keylineage writes one"
    assert kubectl.read_refusal(command) != ""
    assert rotate_run._unwritten(command, ("", None)) != ""


def test_a_plan_read_back_holding_another_kubectl_command_is_refused_before_anything_runs():
    built = plan_for()
    leak = (*SCOPE, "get", "secret/pinecone-creds", "-o", "yaml")
    doctored = Plan(built.recipe, built.phase, built.inputs, (Step("leak", "Read it", "read", (leak,)), *built.steps))  # fmt: skip
    with pytest.raises(PlanError, match="a step runs a program keylineage does not run"):
        from_document(doctored.document())
    # A write keylineage writes, said to be a read, is not run by a check.
    restart = (*SCOPE, "rollout", "restart", "deployment/search")
    doctored = Plan(built.recipe, built.phase, built.inputs, (Step("sneak", "Check", "read", (restart,)), *built.steps))  # fmt: skip
    with pytest.raises(PlanError, match="a check runs reads unapproved"):
        rotate_run.checkable(from_document(doctored.document()))


def test_kubectl_runs_with_the_user_s_kuberc_left_unread():
    environ = rotate_run._environment((*SCOPE, "auth", "can-i", "patch", ES))
    assert (environ["KUBERC"], environ["KUBECTL_KUBERC"]) == ("off", "false")
    assert "KUBERC" not in rotate_run._environment(("aws", "sts")) or os.environ.get("KUBERC")


# --- A read that waits ------------------------------------------------------------------------------------


def test_a_step_waits_only_as_a_read_for_a_change_an_earlier_step_kept():
    read = ("kubectl", "config", "get-contexts", "prod", "--output=name")
    with pytest.raises(PlanError, match="only a read step checks or keeps its output"):
        Step("w", "Wait", "write", (read,), waits=5)
    with pytest.raises(PlanError, match="only a read step checks or keeps its output"):
        Step("w", "Wait", "write", (read,), differs="x")
    with pytest.raises(PlanError, match="waits is a number of seconds, at most 3600"):
        Step("w", "Wait", "read", (read,), waits=3601)
    with pytest.raises(PlanError, match="waits is a number of seconds"):
        Step("w", "Wait", "read", (read,), waits=True)
    with pytest.raises(PlanError, match="differs must be a plain name"):
        Step("w", "Wait", "read", (read,), differs="Not plain")
    with pytest.raises(PlanError, match="differs names <<kept>>, which no earlier step keeps"):
        Plan("kubernetes-sync", "sync", (), (Step("w", "Wait", "read", (read,), differs="kept"),))
    document = plan_for().document()
    document["steps"][9]["waits"] = "120"
    with pytest.raises(PlanError, match="a step's fields are not as keylineage writes them"):
        from_document(document)


SYNCED_READ = (*SCOPE, "get", ES, f"--output=jsonpath={kubectl.SYNCED}")


def test_only_a_refresh_or_a_rollout_is_waited_for():
    # Any other read run again and again would be a check that asks a vendor for an hour, with the user's login.
    for read in (
        ("kubectl", "config", "get-contexts", "prod", "--output=name"),
        (*SCOPE, "get", ES, f"--output=jsonpath={kubectl.SYNC_STATE}"),
        (*SCOPE, "auth", "can-i", "patch", ES),
        ("aws", "sts", "get-caller-identity"),
    ):
        with pytest.raises(PlanError, match="only a refresh or a rollout is waited for"):
            Plan("kubernetes-sync", "sync", (), (Step("w", "Wait", "read", (read,), waits=5),))
    Plan("kubernetes-sync", "sync", (), (Step("w", "Wait", "read", (SYNCED_READ,), waits=5),))
    rollout = (*SCOPE, "rollout", "status", "deployment/search", "--timeout=60s")
    Plan("kubernetes-sync", "sync", (), (Step("w", "Wait", "read", (rollout,), waits=5),))
    # A plan read back with a wait put on another read, and hashed again, is refused.
    built = plan_for()
    document = built.document()
    document["steps"][2]["waits"] = 3600
    edited = Plan(built.recipe, built.phase, built.inputs, built.steps)
    document["hash"] = edited.hash
    with pytest.raises(
        PlanError, match="step refreshes-1: only a refresh or a rollout is waited for"
    ):
        from_document(document)
    # Nor on an undo step.
    write = Step("w", "Write", "write", (("aws", "x"),), undo=(Step("u", "Wait", "read", (("aws", "sts"),), waits=5),))  # fmt: skip
    with pytest.raises(PlanError, match="step u: only a refresh or a rollout is waited for"):
        Plan("aws-iam-key", "introduce", (), (write,))


def test_a_plan_that_waits_has_schema_1_1_and_every_other_keeps_1_0_and_its_hash():
    built = plan_for()
    assert built.schema == "1.1"
    document = built.document()
    for schema, said in (("1.0", "the plan has schema 1.0, but its steps are those of schema 1.1"), ("1.2", "this build reads 1.0 and 1.1")):  # fmt: skip
        with pytest.raises(PlanError, match=re.escape(said)):
            from_document(document | {"schema": schema})
    other = Plan("aws-iam-key", "introduce", (), (Step("who", "Who", "read", (("aws", "sts", "get-caller-identity"),)),))  # fmt: skip
    assert other.schema == other.document()["schema"] == "1.0"
    assert from_document(other.document()) == other
    with pytest.raises(
        PlanError, match=re.escape("the plan has schema 1.1, but its steps are those of schema 1.0")
    ):
        from_document(other.document() | {"schema": "1.1"})
    differs_only = Plan("kubernetes-sync", "sync", (), (Step("a", "A", "read", (SYNCED_READ,), capture="x"), Step("b", "B", "read", (SYNCED_READ,), differs="x")))  # fmt: skip
    assert differs_only.schema == "1.1"
    waits_only = Plan("kubernetes-sync", "sync", (), (Step("a", "A", "read", (SYNCED_READ,), matches="x", waits=5),))  # fmt: skip
    assert waits_only.schema == "1.1"


def test_a_check_runs_each_read_once_and_names_one_context():
    # A check is never made to wait: what a read waits for is a change it does not make.
    plan = Plan("kubernetes-sync", "sync", (), (Step("w", "Wait", "read", (SYNCED_READ,), matches="never", waits=3600),))  # fmt: skip
    asked = []
    results = rotate_run.execute(plan, True, lambda pipeline, secret: asked.append(pipeline) or (True, "1-a/True/SecretSynced", ""))  # fmt: skip
    assert len(asked) == 1
    assert results[0].detail == "the output is not of the expected form"
    # An edited plan cannot send its reads to the other contexts of the kubeconfig.
    built = plan_for()
    other = (*SCOPE[:1], "--context=staging", "--namespace=ml", "auth", "can-i", "patch", ES)
    doctored = Plan(built.recipe, built.phase, built.inputs, (*built.steps, Step("other", "Ask another", "read", (other,))))  # fmt: skip
    with pytest.raises(
        PlanError, match="the plan's kubectl commands name 2 contexts: a plan asks one cluster"
    ):
        rotate_run.checkable(doctored)
    context = ("kubectl", "config", "get-contexts", "staging", "--output=name")
    doctored = Plan(built.recipe, built.phase, built.inputs, (Step("ctx", "Ask", "read", (context,)), *built.steps[1:]))  # fmt: skip
    with pytest.raises(PlanError, match="name 2 contexts"):
        rotate_run.checkable(doctored)
    assert kubectl.context_of(("kubectl", "proxy")) == ""


@pytest.mark.parametrize(
    "said",
    [
        'Error from server (NotFound): externalsecrets.external-secrets.io "pinecone" not found',
        'Error from server (Forbidden): deployments.apps "search" is forbidden: User "x" cannot get',
        'error: deployment "search" exceeded its progress deadline',
        "error: rollout status is only available for RollingUpdate strategy type",
        "error: no status viewer has been implemented for Rollout",
    ],
)
def test_a_wait_ends_at_once_on_a_failure_asking_again_cannot_change(monkeypatch, said):
    monkeypatch.setattr(rotate_run, "WAIT_SECONDS", 0)
    plan = Plan("kubernetes-sync", "sync", (), (Step("w", "Wait", "read", (SYNCED_READ,), waits=3600),))  # fmt: skip
    asked = []
    results = rotate_run.execute(plan, False, lambda pipeline, secret: asked.append(1) or (False, "", said))  # fmt: skip
    assert (len(asked), results[0].detail) == (1, said)
    # A failure that may pass is asked again: a connection refused, a timeout.
    times = iter(range(0, 100, 10))
    monkeypatch.setattr(rotate_run.time, "monotonic", times.__next__)
    plan = Plan("kubernetes-sync", "sync", (), (Step("w", "Wait", "read", (SYNCED_READ,), waits=30),))  # fmt: skip
    asked.clear()
    results = rotate_run.execute(plan, False, lambda pipeline, secret: asked.append(1) or (False, "", "error: timed out waiting for the condition"))  # fmt: skip
    assert len(asked) > 1
    assert (
        results[0].detail == "error: timed out waiting for the condition; still so after 30 seconds"
    )


def test_a_read_that_waits_is_run_again_until_what_it_waits_for_has_changed(monkeypatch):
    monkeypatch.setattr(rotate_run, "WAIT_SECONDS", 0)
    read = SYNCED_READ
    plan = Plan(
        "kubernetes-sync",
        "sync",
        (),
        (
            Step("before", "Keep", "read", (read,), capture="kept"),
            Step("after", "Wait", "read", (read,), differs="kept", waits=30),
        ),
    )
    printed = iter(["1-a", "1-a", "1-a", "1-b"])

    def answer(pipeline, secret):
        return True, next(printed), ""

    results = rotate_run.execute(plan, False, answer)
    assert [(r.id, r.status, r.output) for r in results] == [("before", "ok", "1-a"), ("after", "ok", "1-b")]  # fmt: skip
    # Never changed: it fails once its time is over, saying so.
    monkeypatch.setattr(rotate_run.time, "monotonic", iter(range(0, 1000, 10)).__next__)
    results = rotate_run.execute(plan, False, lambda pipeline, secret: (True, "1-a", ""))
    assert results[1].status == "failed"
    assert (
        results[1].detail == "unchanged: it is still 1-a (kept as kept); still so after 30 seconds"
    )
    # In a check, a read whose kept value an earlier failed read never gave fails at once.
    results = rotate_run.execute(plan, True, lambda pipeline, secret: (False, "", "refused"))
    assert results[1].detail == "needs <<kept>>, which no earlier step that ran has given"


# --- The whole change, through real pipes ----------------------------------------------------------------


def _cluster(**workloads: dict) -> dict:
    return {
        "contexts": ["prod", "staging"],
        "external_secrets": {
            "pinecone": {
                "store": "secret/ml/pinecone",
                "field": "api_key",
                "target": "pinecone-creds",
                "secret_key": "api-key",
                "policy": "",
                "interval": "1h",
                "ready": "True",
                "synced": "1-0000",
                "annotations": {},
                "seen": {},
                "runs": True,
                "lag": 2,
                "store_fails": False,
            }
        },
        "secrets": {"pinecone-creds": {"api-key": "old"}},
        "workloads": {
            "deployment/search": {"paused": False, "strategy": "", "fails": False, "reads": "pinecone-creds", "sees": {"api-key": "old"}},
            "statefulset/index": {"paused": False, "strategy": "RollingUpdate", "fails": False, "reads": "pinecone-creds", "sees": {"api-key": "old"}},
        }
        | workloads,
    }  # fmt: skip


@pytest.fixture
def tools(tmp_path: Path, monkeypatch) -> Path:
    state = tmp_path / "stores"
    state.mkdir()
    programs = tmp_path / "bin"
    programs.mkdir()
    for name in ("pc", "vault", "kubectl"):
        program = programs / name
        program.write_text(f"#!{sys.executable}\nimport sys\nsys.path.insert(0, {str(Path(__file__).parent)!r})\nimport fake_pinecone\nsys.exit(fake_pinecone.main())\n")  # fmt: skip
        program.chmod(program.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", f"{programs}{os.pathsep}/usr/bin{os.pathsep}/bin")
    monkeypatch.setenv("FAKE_STORES", str(state))
    monkeypatch.setenv("VAULT_ADDR", "https://vault.example.com:8200")
    monkeypatch.delenv("VAULT_AGENT_ADDR", raising=False)
    monkeypatch.delenv("VAULT_NAMESPACE", raising=False)
    monkeypatch.setattr(rotate_run, "WAIT_SECONDS", 0.01)
    (state / "state.json").write_text(json.dumps({"keys": [{"id": OLD, "name": "prod", "project_id": PROJECT, "roles": ["ProjectEditor"]}], "vault": {"secret/ml/pinecone": {"api_key": "old", "host": "h1"}}, "kv1": [], "databricks": {}, "k8s": _cluster()}))  # fmt: skip
    return state


def held(state: Path) -> dict:
    return json.loads((state / "state.json").read_text())


def change(state: Path, edit) -> None:
    found = held(state)
    edit(found["k8s"])
    (state / "state.json").write_text(json.dumps(found))


def asked(state: Path) -> list[list[str]]:
    return [json.loads(line) for line in (state / "log").read_text().splitlines()]


SYNC = ["rotate", "plan", "kubernetes-sync", "--context", "prod", "--namespace", "ml", "--external-secret", "pinecone", "--workload", "deployment/search", "--workload", "statefulset/index"]  # fmt: skip


def planned(capfd, *args: str) -> str:
    assert main([*SYNC, *args]) == 0, capfd.readouterr().err
    return capfd.readouterr().out.strip().splitlines()[-1].removeprefix("plan hash: ")


def test_introduce_then_sync_brings_the_new_key_into_every_workload_and_nothing_holds_it(tools, tmp_path, capfd):  # fmt: skip
    introduce = tmp_path / "introduce.json"
    assert main(["rotate", "plan", "pinecone-api-key", f"--organization={ORGANIZATION}", "--project", PROJECT, "--old-key", OLD, "--name", "PINECONE__PROD__PROJECT_EDITOR__V1", "--store", "vault:[secret]ml/pinecone#api_key", "--out", str(introduce)]) == 0  # fmt: skip
    approved = capfd.readouterr().out.strip().splitlines()[-1].removeprefix("plan hash: ")
    assert main(["rotate", "apply", str(introduce), "--approve", approved]) == 0
    capfd.readouterr()
    assert held(tools)["vault"]["secret/ml/pinecone"]["api_key"] == NEW_VALUE
    # The cluster still holds the old value: the operator has not refreshed, and the pods were not restarted.
    assert held(tools)["k8s"]["secrets"]["pinecone-creds"] == {"api-key": "old"}

    plan = tmp_path / "sync.json"
    approved = planned(capfd, "--out", str(plan))
    assert main(["rotate", "check", str(plan)]) == 0
    checked = capfd.readouterr().out
    assert "ok       context [read]: prod\n" in checked
    assert "ok       refreshes-1 [read]: /1h//True\n" in checked
    assert "ok       synced-before-1 [read]: 1-0000/True/SecretSynced\n" in checked
    assert "ok       not-pinned-1 [read]\n" in checked
    assert "not-run  sync-1 [write] (a check changes nothing)\n" in checked
    assert main(["rotate", "apply", str(plan), "--approve", approved]) == 0
    out, err = capfd.readouterr()
    assert "ok       sync-1 [write]: externalsecret.external-secrets.io/pinecone annotated\n" in out
    assert re.search(r"ok       synced-1 \[read\]: 1-[0-9a-f]{28}/True/SecretSynced\n", out)
    assert re.search(r"ok       ready-1 \[read\]: 1-[0-9a-f]{28}/True/SecretSynced\n", out)
    assert 'ok       rolled-out-2 [read]: statefulset "index" successfully rolled out\n' in out
    cluster = held(tools)["k8s"]
    assert cluster["external_secrets"]["pinecone"]["annotations"] == {"force-sync": dict(from_document(json.loads(plan.read_text())).inputs)["force_sync"]}  # fmt: skip
    # Each workload was restarted after the refresh: its new pods read the new key.
    assert [w["sees"] for w in cluster["workloads"].values()] == [{"api-key": NEW_VALUE}] * 2
    # Every kubectl command named the context and the namespace, but the kubeconfig's own read; none asked for a Secret.
    commands = [c for c in asked(tools) if c[0] == "kubectl"]
    assert all(c[1:3] == ["--context=prod", "--namespace=ml"] for c in commands if c[1] != "config")
    assert not any("secret" in word.split("/")[0] for c in commands for word in c[1:] if not word.startswith("externalsecrets"))  # fmt: skip
    # No Secret's `.data`, and not its `data-hash` annotation, which is made from its value. An ExternalSecret's
    # `.spec.data` is its list of references, read only for the versions they pin.
    assert not any(("{.data" in word or "data-hash" in word or "annotations" in word) for c in commands for word in c)  # fmt: skip
    for written in (plan, Path(f"{plan}.log"), introduce, Path(f"{introduce}.log")):
        assert NEW_VALUE not in written.read_text()
    assert NEW_VALUE not in out + err


def test_a_refresh_that_never_comes_stops_the_plan_before_any_restart(tools, tmp_path, capfd):
    change(tools, lambda k8s: k8s["external_secrets"]["pinecone"].update(runs=False))
    plan = tmp_path / "sync.json"
    approved = planned(capfd, "--sync-timeout", "1", "--out", str(plan))
    assert main(["rotate", "apply", str(plan), "--approve", approved]) == 1
    out = capfd.readouterr().out
    assert "failed   synced-1 [read]: 1-0000/True/SecretSynced (unchanged: it is still 1-0000/True/SecretSynced (kept as synced_1); still so after 1 seconds)\n" in out  # fmt: skip
    assert "not-run  restart-1 [write] (an earlier step failed)\n" in out
    assert not any(c[:1] == ["kubectl"] and "restart" in c for c in asked(tools))
    assert [w["sees"] for w in held(tools)["k8s"]["workloads"].values()] == [{"api-key": "old"}] * 2


def test_a_refresh_that_fails_leaves_the_version_and_stops_the_plan_too(tools, tmp_path, capfd):
    change(tools, lambda k8s: k8s["external_secrets"]["pinecone"].update(store_fails=True, lag=0))
    plan = tmp_path / "sync.json"
    approved = planned(capfd, "--sync-timeout", "1", "--out", str(plan))
    assert main(["rotate", "apply", str(plan), "--approve", approved]) == 1
    # The wait ends when Ready turns False; the operator's next tries are given a while, then the plan stops
    # with the condition's reason: never its message.
    out = capfd.readouterr().out
    assert "ok       synced-1 [read]: 1-0000/False/SecretSyncedError\n" in out
    assert (
        "failed   ready-1 [read]: 1-0000/False/SecretSyncedError (the output is not of the expected form; still so after 1 seconds)\n"
        in out
    )
    assert not any("restart" in c for c in asked(tools))


def test_a_refresh_that_fails_once_and_then_succeeds_goes_on(tools, tmp_path, capfd):
    # A provider's error the operator's next try mends (a Vault 503, throttling) does not stop the plan.
    change(tools, lambda k8s: k8s["external_secrets"]["pinecone"].update(store_fails=2, lag=0))
    plan = tmp_path / "sync.json"
    approved = planned(capfd, "--out", str(plan))
    assert main(["rotate", "apply", str(plan), "--approve", approved]) == 0
    out = capfd.readouterr().out
    assert "ok       synced-1 [read]: 1-0000/False/SecretSyncedError\n" in out
    assert re.search(r"ok       ready-1 \[read\]: 1-[0-9a-f]{28}/True/SecretSynced\n", out)
    assert "ok       rolled-out-2 [read]" in out


def test_a_rerun_of_the_same_plan_sees_no_refresh_and_restarts_nothing(tools, tmp_path, capfd):
    plan = tmp_path / "sync.json"
    approved = planned(capfd, "--sync-timeout", "1", "--out", str(plan))
    assert main(["rotate", "apply", str(plan), "--approve", approved]) == 0
    capfd.readouterr()
    restarts = sum("restart" in c for c in asked(tools))
    # The same force-sync value changes nothing: the operator does not refresh, and the plan stops.
    assert main(["rotate", "apply", str(plan), "--approve", approved]) == 1
    assert "failed   synced-1 [read]" in capfd.readouterr().out
    assert sum("restart" in c for c in asked(tools)) == restarts


def test_a_new_plan_has_a_value_of_its_own_and_refreshes_again(tools, tmp_path, capfd, monkeypatch):
    times = iter(["20261204T120000Z", "20261204T120500Z"])

    class Clock:
        """The time a plan is made, as the two plans are made five minutes apart; any other time, as it is."""

        @staticmethod
        def now(zone):
            class When:
                def strftime(self, form: str) -> str:
                    made = "%Y%m%dT%H%M%SZ"
                    return (
                        form.replace(made, next(times)) if made in form else "2026-12-04T12:00:00Z"
                    )

            return When()

    monkeypatch.setattr("keylineage.cli.datetime", Clock)
    for number in (1, 2):
        plan = tmp_path / f"sync{number}.json"
        approved = planned(capfd, "--sync-timeout", "1", "--out", str(plan))
        assert main(["rotate", "apply", str(plan), "--approve", approved]) == 0, (
            capfd.readouterr().out
        )
        capfd.readouterr()
    assert held(tools)["k8s"]["external_secrets"]["pinecone"]["annotations"] == {
        "force-sync": "keylineage-20261204T120500Z"
    }


def test_a_rollout_that_fails_stops_the_plan_and_says_not_to_retire(tools, tmp_path, capfd):
    change(tools, lambda k8s: k8s["workloads"]["deployment/search"].update(fails=True))
    plan = tmp_path / "sync.json"
    approved = planned(capfd, "--rollout-timeout", "1", "--out", str(plan))
    printed = render(from_document(json.loads(plan.read_text())))
    assert "do not retire the old key" in printed
    assert main(["rotate", "apply", str(plan), "--approve", approved]) == 1
    out = capfd.readouterr().out
    # A deadline exceeded is not waited out: asking again cannot change it.
    assert 'failed   rolled-out-1 [read] (error: deployment "search" exceeded its progress deadline)\n' in out  # fmt: skip
    assert sum(c[3:5] == ["rollout", "status"] for c in asked(tools)) == 1
    # The next workload is left as it was, on the old key, which still works: nothing is rolled back.
    assert "not-run  restart-2 [write] (an earlier step failed)\n" in out
    assert held(tools)["k8s"]["workloads"]["statefulset/index"]["sees"] == {"api-key": "old"}
    assert not any("undo" in c for c in asked(tools))


def test_a_paused_deployment_or_a_denied_login_stops_the_check_before_any_change(tools, tmp_path, capfd):  # fmt: skip
    change(tools, lambda k8s: (k8s["workloads"]["deployment/search"].update(paused=True), k8s["workloads"]["statefulset/index"].update(strategy="OnDelete"), k8s.update(denied=["statefulsets.apps/index"])))  # fmt: skip
    plan = tmp_path / "sync.json"
    planned(capfd, "--out", str(plan))
    assert main(["rotate", "check", str(plan)]) == 1
    out = capfd.readouterr().out
    assert "failed   restartable-1 [read]: true (the output is not of the expected form)\n" in out
    assert "failed   may-restart-2 [read] (exit code 1)\n" in out
    # OnDelete replaces no pod on a restart: the new key would never be read.
    assert (
        "failed   restartable-2 [read]: OnDelete/ (the output is not of the expected form)\n" in out
    )


def test_a_login_that_may_restart_but_not_watch_stops_the_check_before_any_change(tools, tmp_path, capfd):  # fmt: skip
    # Under a Role of get and patch alone, `rollout status` would be refused after the restart.
    change(tools, lambda k8s: k8s.update(denied=["watch deployments.apps/search", "list statefulsets.apps/index"]))  # fmt: skip
    plan = tmp_path / "sync.json"
    planned(capfd, "--out", str(plan))
    assert main(["rotate", "check", str(plan)]) == 1
    out = capfd.readouterr().out
    assert "ok       may-restart-1 [read]: yes\n" in out
    assert "ok       may-list-1 [read]: yes\n" in out
    assert "failed   may-watch-1 [read] (exit code 1)\n" in out
    assert "failed   may-list-2 [read] (exit code 1)\n" in out
    assert "ok       may-watch-2 [read]: yes\n" in out


def test_a_partitioned_statefulset_stops_the_check(tools, tmp_path, capfd):
    # `rollout status` says a partitioned roll out is complete while the pods below the partition keep the old key.
    change(tools, lambda k8s: k8s["workloads"]["statefulset/index"].update(partition=2))
    plan = tmp_path / "sync.json"
    planned(capfd, "--out", str(plan))
    assert main(["rotate", "check", str(plan)]) == 1
    assert "failed   restartable-2 [read]: RollingUpdate/2 (the output is not of the expected form)\n" in capfd.readouterr().out  # fmt: skip
    change(tools, lambda k8s: k8s["workloads"]["statefulset/index"].update(partition=0))
    assert main(["rotate", "check", str(plan)]) == 0
    assert "ok       restartable-2 [read]: RollingUpdate/0\n" in capfd.readouterr().out


def test_an_external_secret_that_writes_no_secret_stops_the_check(tools, tmp_path, capfd):
    # With creationPolicy None the operator says SecretSynced and writes nothing: a refresh would prove nothing.
    change(tools, lambda k8s: k8s["external_secrets"]["pinecone"].update(creation="None"))
    plan = tmp_path / "sync.json"
    planned(capfd, "--out", str(plan))
    assert main(["rotate", "check", str(plan)]) == 1
    assert "failed   refreshes-1 [read]: /1h/None/True (the output is not of the expected form)\n" in capfd.readouterr().out  # fmt: skip


def test_a_workload_that_is_not_there_is_not_waited_for(tools, tmp_path, capfd):
    plan = tmp_path / "sync.json"
    approved = planned(capfd, "--workload", "daemonset/gone", "--out", str(plan))
    assert main(["rotate", "check", str(plan)]) == 1
    assert 'failed   restartable-3 [read] (Error from server (NotFound): daemonsets.apps "gone" not found)\n' in capfd.readouterr().out  # fmt: skip
    assert approved


def test_a_login_the_cluster_does_not_say_yes_to_is_not_taken_to_be_allowed():
    # `auth can-i` exits 1 on "no"; were an answer other than "yes" to come with success, it is still no.
    plan = plan_for()

    def answer(pipeline, secret):
        command = pipeline[0]
        return True, "no" if "can-i" in command else "prod", ""

    results = {r.id: r for r in rotate_run.execute(plan, True, answer)}
    assert results["may-sync-1"].status == results["may-restart-1"].status == "failed"
    assert results["may-sync-1"].detail == "expected yes"


def test_a_context_the_kubeconfig_does_not_have_stops_the_plan_at_its_first_read(tools, tmp_path, capfd):  # fmt: skip
    plan = tmp_path / "sync.json"
    assert main([*SYNC[:4], "kind-other", *SYNC[5:], "--out", str(plan)]) == 0
    approved = capfd.readouterr().out.strip().splitlines()[-1].removeprefix("plan hash: ")
    assert main(["rotate", "apply", str(plan), "--approve", approved]) == 1
    out = capfd.readouterr().out
    assert out.splitlines()[0] == "failed   context [read] (error: context kind-other not found)"
    assert held(tools)["k8s"]["external_secrets"]["pinecone"]["annotations"] == {}


def test_an_external_secret_that_does_not_refresh_when_asked_stops_the_check(
    tools, tmp_path, capfd
):
    change(tools, lambda k8s: k8s["external_secrets"]["pinecone"].update(policy="CreatedOnce"))
    plan = tmp_path / "sync.json"
    planned(capfd, "--out", str(plan))
    assert main(["rotate", "check", str(plan)]) == 1
    assert "failed   refreshes-1 [read]: CreatedOnce/1h//True (the output is not of the expected form)\n" in capfd.readouterr().out  # fmt: skip


def test_an_external_secret_that_pins_a_version_stops_the_check(tools, tmp_path, capfd):
    change(tools, lambda k8s: k8s["external_secrets"]["pinecone"].update(pinned="2"))
    plan = tmp_path / "sync.json"
    planned(capfd, "--out", str(plan))
    assert main(["rotate", "check", str(plan)]) == 1
    assert "failed   not-pinned-1 [read]: 2 (expected nothing)\n" in capfd.readouterr().out


def test_the_cli_refuses_what_a_sync_does_not_take(tools, tmp_path, capfd):
    assert main([*SYNC, "--store", "vault:[secret]ml/pinecone#api_key"]) == 1
    assert "kubernetes-sync writes to no store" in capfd.readouterr().err
    assert main([*SYNC, "--credential", "pinecone-prod"]) == 1
    assert "--credential finds the ExternalSecrets and workloads that read it in a graph: give --graph" in capfd.readouterr().err  # fmt: skip
    assert main([*SYNC, "--phase", "introduce"]) == 1
    assert "phase must be one of sync" in capfd.readouterr().err
    planned(capfd)  # named by hand: what else reads the credential is said not to be known
    assert main([*SYNC]) == 0
    assert (
        "Named by hand: what else reads the credential is not known here" in capfd.readouterr().out
    )


# --- Found in a graph ----------------------------------------------------------------------------------


MANIFESTS = {
    "store.yaml": """
apiVersion: external-secrets.io/v1
kind: SecretStore
metadata: {name: vault, namespace: ml}
spec:
  provider:
    vault: {server: "https://vault.example.com:8200", path: secret, version: v2}
---
apiVersion: external-secrets.io/v1
kind: SecretStore
metadata: {name: vault, namespace: other}
spec:
  provider:
    vault: {server: "https://vault.example.com:8200", path: secret, version: v2}
---
apiVersion: external-secrets.io/v1
kind: SecretStore
metadata: {name: aws}
spec:
  provider:
    aws: {service: SecretsManager, region: eu-west-1}
""",
    "es.yaml": """
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata: {name: pinecone, namespace: ml}
spec:
  secretStoreRef: {name: vault}
  target: {name: pinecone-creds}
  data:
    - secretKey: api-key
      remoteRef: {key: ml/pinecone, property: api_key}
    - secretKey: host
      remoteRef: {key: ml/pinecone, property: host}
---
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata: {name: whole, namespace: ml}
spec:
  secretStoreRef: {name: vault}
  dataFrom:
    - extract: {key: ml/pinecone}
---
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata: {name: from-aws}
spec:
  secretStoreRef: {name: aws}
  data:
    - secretKey: key
      remoteRef: {key: prod/pinecone}
---
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata: {name: pinned, namespace: ml}
spec:
  secretStoreRef: {name: vault}
  data:
    - secretKey: key
      remoteRef: {key: ml/pinecone, property: api_key, version: "2"}
---
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata: {name: elsewhere, namespace: other}
spec:
  secretStoreRef: {name: vault}
  data:
    - secretKey: key
      remoteRef: {key: ml/pinecone, property: api_key}
---
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata: {name: unrelated, namespace: ml}
spec:
  secretStoreRef: {name: vault}
  data:
    - secretKey: key
      remoteRef: {key: ml/langsmith, property: api_key}
""",
    "workloads.yaml": """
apiVersion: apps/v1
kind: Deployment
metadata: {name: search, namespace: ml}
spec:
  template:
    spec:
      containers:
        - name: api
          env:
            - name: PINECONE_API_KEY
              valueFrom: {secretKeyRef: {name: pinecone-creds, key: api-key}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: hosts-only, namespace: ml}
spec:
  template:
    spec:
      containers:
        - name: api
          env:
            - name: PINECONE_HOST
              valueFrom: {secretKeyRef: {name: pinecone-creds, key: host-other}}
---
apiVersion: apps/v1
kind: StatefulSet
metadata: {name: index, namespace: ml}
spec:
  template:
    spec:
      containers:
        - name: idx
          envFrom:
            - secretRef: {name: whole}
---
apiVersion: apps/v1
kind: DaemonSet
metadata: {name: agent}
spec:
  template:
    spec:
      volumes:
        - name: creds
          secret: {secretName: from-aws}
        - name: projected
          projected:
            sources:
              - secret: {name: pinecone-creds}
      containers: [{name: a, image: x}]
---
apiVersion: batch/v1
kind: CronJob
metadata: {name: nightly, namespace: ml}
spec:
  jobTemplate:
    spec:
      template:
        spec:
          containers:
            - name: j
              envFrom: [{secretRef: {name: pinecone-creds}}]
---
apiVersion: v1
kind: Pod
metadata: {name: debug, namespace: ml}
spec:
  containers:
    - name: d
      envFrom: [{secretRef: {name: pinned}}]
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: other-team, namespace: other}
spec:
  template:
    spec:
      containers:
        - name: o
          envFrom: [{secretRef: {name: elsewhere}}]
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: langsmith, namespace: ml}
spec:
  template:
    spec:
      containers:
        - name: l
          envFrom: [{secretRef: {name: unrelated}}]
""",
    "operators.yaml": """
apiVersion: secrets.hashicorp.com/v1beta1
kind: VaultStaticSecret
metadata: {name: vso, namespace: ml}
spec: {type: kv-v2, mount: secret, path: ml/pinecone, destination: {name: vso-creds}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: reads-vso, namespace: ml}
spec:
  template:
    spec:
      containers:
        - name: v
          envFrom: [{secretRef: {name: vso-creds}}]
---
apiVersion: secrets-store.csi.x-k8s.io/v1
kind: SecretProviderClass
metadata: {name: spc, namespace: ml}
spec:
  provider: vault
  parameters:
    vaultAddress: https://vault.example.com:8200
    roleName: app
    objects: |
      - objectName: "key"
        secretPath: "secret/data/ml/pinecone"
        secretKey: "api_key"
  secretObjects:
    - secretName: csi-creds
      type: Opaque
      data:
        - {objectName: key, key: api-key}
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: injected
  namespace: ml
spec:
  template:
    metadata:
      annotations:
        vault.hashicorp.com/agent-inject-secret-pinecone: secret/data/ml/pinecone
    spec:
      containers: [{name: a, image: x}]
""",
}


@pytest.fixture
def graph(tmp_path: Path, capfd) -> Path:
    tree = tmp_path / "tree"
    tree.mkdir()
    for name, text in MANIFESTS.items():
        (tree / name).write_text(text)
    copies = tmp_path / "copies.toml"
    copies.write_text(
        '[copies]\npinecone-prod = ["vault:[secret]ml/pinecone#api_key", "aws-sm:prod/pinecone"]\n'
    )
    path = tmp_path / "graph.json"
    assert main(["scan", str(tree), "--copies", str(copies), "--json", str(path)]) == 0
    capfd.readouterr()
    return path


def test_every_way_a_manifest_reads_the_credential_is_planned_or_listed_as_not_handled(graph):
    synced, workloads, not_handled = kubernetes.from_graph(
        json.loads(graph.read_text()), "pinecone-prod", "ml"
    )
    # The ExternalSecret of the copy's field, the one of the whole secret, and one that states no namespace.
    assert synced == ["from-aws", "pinecone", "whole"]
    # By env, envFrom, and a volume and a projected one; not the one that reads only a key no refresh writes.
    assert workloads == ["DaemonSet/agent", "Deployment/search", "StatefulSet/index"]
    assert not_handled == [
        "operators.yaml:44: the Vault Agent injector writes vault:secret/data/ml/pinecone into a pod's files itself: a process that read it only at its start must be restarted by hand",
        "operators.yaml:26: the Secrets Store CSI driver mounts vault:secret/data/ml/pinecone#api_key as a file, changed only when its rotation is on: restart the pods that mount it by hand",
        "CronJob nightly (workloads.yaml:62) reads the Secret pinecone-creds: each run starts new pods, which read the new value; a run already going holds the old one",
        "Deployment reads-vso (operators.yaml:15) reads the Secret vso-creds, filled by the Vault Secrets Operator, which refreshes it on its own schedule and restarts only what its rolloutRestartTargets name",
        "Deployment other-team (workloads.yaml:80) reads the Secret elsewhere, made by the ExternalSecret elsewhere (es.yaml:47) in namespace other: plan it on its own (--namespace other)",
        "Pod debug (workloads.yaml:70) reads the Secret pinned, made by the ExternalSecret pinned (es.yaml:38), which asks for version 2 of the store's secret: a refresh brings that version again, not the new one",
        "the Secret csi-creds, synced by the Secrets Store CSI driver, only while a pod mounts it, and anew only when the driver's rotation is on; no workload in the graph reads it",
    ]


def test_a_credential_with_no_copy_in_the_graph_is_refused(graph):
    with pytest.raises(PlanError, match="no copy of the credential 'other' is in the graph"):
        kubernetes.from_graph(json.loads(graph.read_text()), "other", "ml")
    found = kubernetes.from_graph(
        {"nodes": [{"id": "k8s-secret:.:ml/hand", "kind": "k8s-secret", "attrs": {"unit": ".", "namespace": "ml", "name": "hand"}}],
         "edges": [{"src": "k8s-secret:.:ml/hand", "dst": "credential:c", "kind": "copy-of"}]},
        "c", "ml",
    )  # fmt: skip
    assert found == ([], [], ["the Secret hand, written another way, not by an ExternalSecret; no workload in the graph reads it"])  # fmt: skip
    # A graph made before the ExternalSecret's name was kept is not taken for one without it.
    with pytest.raises(
        PlanError, match=r"the graph does not name the ExternalSecret at es.yaml:3: .*scan again"
    ):
        kubernetes.from_graph(
            {"edges": [{"src": "vault:[s]k#f", "dst": "credential:c", "kind": "copy-of"},
                       {"src": "k8s-secret:.:ml/s", "dst": "vault:[s]k#f", "kind": "synced-from", "evidence": [{"file": "es.yaml", "line": 3, "reader": "eso.external-secret"}]}]},
            "c", "ml",
        )  # fmt: skip


def test_plan_from_a_graph_lists_what_it_does_not_handle_and_seals_it(
    graph, tools, tmp_path, capfd
):
    plan = tmp_path / "sync.json"
    base = ["rotate", "plan", "kubernetes-sync", "--context", "prod", "--namespace", "ml", "--graph", str(graph), "--credential", "pinecone-prod"]  # fmt: skip
    assert main([*base, "--workload", "deployment/search", "--out", str(plan)]) == 0
    printed = capfd.readouterr().out
    read = from_document(json.loads(plan.read_text()))
    inputs = dict(read.inputs)
    assert inputs["external_secrets"] == "from-aws, pinecone, whole"
    assert inputs["workloads"] == "Deployment/search, DaemonSet/agent, StatefulSet/index"
    assert inputs["credential"] == "pinecone-prod"
    assert [name for name in inputs if name.startswith("not_handled")] == [f"not_handled_{n:02}" for n in range(1, 8)]  # fmt: skip
    assert "  not_handled_06 = Pod debug (workloads.yaml:70) reads the Secret pinned" in printed
    assert "Manifests do not say which cluster they are deployed to: every command names the context prod.\n" in printed  # fmt: skip
    assert "What reads the credential another way is listed above as not_handled" in printed
    assert "Retire the old key only once this plan has run to its end" in printed


def test_the_external_secret_s_own_name_is_in_the_graph(graph):
    document = json.loads(graph.read_text())
    named = sorted(
        (e["src"], e["attrs"].get("external_secret"))
        for e in document["edges"]
        if e["kind"] == "synced-from"
        and "eso.external-secret" in {v["reader"] for v in e["evidence"]}
    )
    assert ("k8s-secret:.:ml/pinecone-creds#api-key", "pinecone") in named
    assert ("k8s-secret:.:ml/whole", "whole") in named


def test_a_graph_where_only_external_secrets_read_the_credential_lists_nothing_as_not_handled(tools, tmp_path, capfd):  # fmt: skip
    copy = "vault:[secret]ml/pinecone#api_key"
    secret = "k8s-secret:.:ml/pinecone-creds#api-key"
    document = {
        "$keylineage": "graph",
        "schema": SCHEMA,
        "nodes": [
            {"id": secret, "kind": "k8s-secret", "attrs": {"unit": ".", "namespace": "ml", "name": "pinecone-creds", "key": "api-key"}},
            {"id": "workload:.:Deployment/ml/search", "kind": "workload", "attrs": {"unit": ".", "namespace": "ml", "name": "search", "workload_kind": "Deployment"}},
        ],
        "edges": [
            {"src": copy, "dst": "credential:pinecone-prod", "kind": "copy-of"},
            {"src": secret, "dst": copy, "kind": "synced-from", "attrs": {"external_secret": "pinecone"}, "evidence": [{"file": "es.yaml", "line": 9, "reader": "eso.external-secret"}]},
            {"src": "workload:.:Deployment/ml/search", "dst": secret, "kind": "env", "evidence": [{"file": "d.yaml", "line": 3, "reader": "k8s.env-secret-key-ref"}]},
            # Code that asks the store itself reads it anew there: no cluster has a copy to refresh.
            {"src": "file:app.py", "dst": copy, "kind": "mentions", "evidence": [{"file": "app.py", "line": 1, "reader": "python.hvac"}]},
        ],
    }  # fmt: skip
    path = tmp_path / "graph.json"
    path.write_text(json.dumps(document))
    assert main(["rotate", "plan", "kubernetes-sync", "--context", "prod", "--namespace", "ml", "--graph", str(path), "--credential", "pinecone-prod"]) == 0  # fmt: skip
    printed = capfd.readouterr().out
    assert "  not_handled = none\n" in printed and "  workloads = Deployment/search\n" in printed
    assert "listed above as not_handled" not in printed


# --- What a scan could not match or read: never left out without a word -------------------------------------

LAYOUT_STORE = """apiVersion: external-secrets.io/v1
kind: SecretStore
metadata: {name: vault, namespace: ml}
spec:
  provider:
    vault: {server: "https://vault.example.com:8200", path: secret, version: v2}
---
apiVersion: external-secrets.io/v1
kind: SecretStore
metadata: {name: vault}
spec:
  provider:
    vault: {server: "https://vault.example.com:8200", path: secret, version: v2}
"""


def _es(
    name: str,
    namespace: str,
    target: str,
    key: str = "ml/pinecone",
    secret_key: str = "api-key",  # noqa: S107
) -> str:
    stated = f"\n  namespace: {namespace}" if namespace else ""
    return f"""apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: {name}{stated}
spec:
  secretStoreRef: {{name: vault}}
  target: {{name: {target}}}
  data:
    - secretKey: {secret_key}
      remoteRef: {{key: {key}, property: api_key}}
"""


def _reader(
    name: str, namespace: str, secret: str, kind: str = "Deployment", api: str = "apps/v1"
) -> str:
    stated = f"\n  namespace: {namespace}" if namespace else ""
    return f"""apiVersion: {api}
kind: {kind}
metadata:
  name: "{name}"{stated}
spec:
  template:
    spec:
      containers:
        - name: c
          envFrom:
            - secretRef:
                name: "{secret}"
"""


CES = """apiVersion: external-secrets.io/v1
kind: ClusterExternalSecret
metadata:
  name: ces
spec:
  namespaceSelectors: [{matchLabels: {team: ml}}]
  externalSecretSpec:
    secretStoreRef: {name: vault, kind: ClusterSecretStore}
    target: {name: s-ces}
"""
FIND = """apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: find
  namespace: ml
spec:
  secretStoreRef: {name: vault}
  target: {name: s-find}
  dataFrom:
    - find: {name: {regexp: "pinecone.*"}}
"""
KNATIVE = "serving.knative.dev/v1"
ALSO = "the scan could not read this"
OTHER = "1 more unresolved entry elsewhere in the graph, in another namespace or reading other Secrets: see `keylineage scan`"
LAYOUTS = {
    # A manifest that states no namespace is in the plan's, on either side.
    "the workload states no namespace": ({"m.yaml": [_es("a", "ml", "s-a"), _reader("d-a", "", "s-a")]}, ["a"], ["Deployment/d-a"], []),
    "the ExternalSecret states no namespace": ({"m.yaml": [_es("b", "", "s-b"), _reader("d-b", "ml", "s-b")]}, ["b"], ["Deployment/d-b"], []),
    # A Secret is one object in a namespace, whatever part of the tree its manifest is in.
    "the workload is in another part of the tree": ({"base/store.yaml": [LAYOUT_STORE], "base/es.yaml": [_es("e", "ml", "s-e")], "apps/dep.yaml": [_reader("d-e", "ml", "s-e")]}, ["e"], ["Deployment/d-e"], []),
    "a workload in another namespace reads a Secret of the same name": ({"m.yaml": [_es("o", "ml", "s-o"), _reader("d-o", "other", "s-o")]}, ["o"], [], []),
    "a templated workload name": ({"m.yaml": [_es("f", "ml", "s-f"), _reader("{{ .Release.Name }}-api", "ml", "s-f")]}, ["f"], [],
        [f"m.yaml:16: {ALSO} (Deployment name is templated or missing: {{{{ .Release.Name }}}}-api)"]),
    "a templated Secret name": ({"m.yaml": [_es("g", "ml", "s-g"), _reader("d-g", "ml", "{{ .Values.secret }}")]}, ["g"], [],
        [f"m.yaml:25: {ALSO} (secret name is templated or missing: {{{{ .Values.secret }}}})"]),
    "a manifest that does not parse": ({"m.yaml": [_es("t", "ml", "s-t"), "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: x\n  labels: [\n"]}, ["t"], [],
        ["m.yaml: the scan could not read this file in full (yaml-error): what it reads or makes past that point is not known: check by hand whether it holds the credential"]),
    "a kind not read, reading the Secret": ({"m.yaml": [_es("i", "ml", "s-i"), _reader("kn", "ml", "s-i", "Service", KNATIVE), _reader("kn-other", "ml", "unrelated", "Service", KNATIVE)]}, ["i"], [],
        ["m.yaml:25: Service kn: Secret s-i: a Service is not a kind keylineage reads, and it runs containers that read a Secret. Restart it by hand once the Secret is refreshed", OTHER]),
    # What the scan could not read in a file of another namespace alone is counted, not listed.
    "what the scan could not read in another namespace": ({"m.yaml": [_es("v", "ml", "s-v")], "other.yaml": [_reader("d-v", "other", "s-x"), _es("z", "other", "s-z", key="ml/other"), _reader("{{ .Release.Name }}-api", "other", "s-y")]}, ["v"], [], [OTHER]),
    "what the scan could not read where no namespace is stated": ({"m.yaml": [_es("y", "ml", "s-y")], "none.yaml": [_reader("d-y", "", "s-z"), _reader("{{ .Release.Name }}-api", "", "s-y")]}, ["y"], [],
        [f"none.yaml:17: {ALSO} (Deployment name is templated or missing: {{{{ .Release.Name }}}}-api)"]),
    "a file of another namespace that does not parse": ({"m.yaml": [_es("x", "ml", "s-x")], "other.yaml": [_reader("d-x", "other", "s-x"), "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: x\n  labels: [\n"]}, ["x"], [], [OTHER]),
    "what the scan could not read beside the plan's namespace": ({"m.yaml": [_es("w", "ml", "s-w")], "both.yaml": [_reader("d-w", "other", "s-x"), _reader("d-w2", "ml", "s-x"), _reader("{{ .Release.Name }}-api", "other", "s-y")]}, ["w"], [],
        [f"both.yaml:32: {ALSO} (Deployment name is templated or missing: {{{{ .Release.Name }}}}-api)"]),
    "a ClusterExternalSecret": ({"m.yaml": [_es("j", "ml", "s-j"), CES]}, ["j"], [],
        [f"m.yaml:16: {ALSO} (a ClusterExternalSecret is not read: which ExternalSecrets it makes, in which namespaces, is not known: ClusterExternalSecret ces)"]),
    "an ExternalSecret that selects by pattern": ({"m.yaml": [_es("k", "ml", "s-k"), FIND]}, ["k"], [],
        [f"m.yaml:22: {ALSO} (dataFrom selects by pattern or generator: dataFrom)"]),
    "the ExternalSecret's store is not in the scan": ({"apps/es.yaml": [_es("u", "ml", "s-u"), _es("unrelated", "ml", "s-x", key="ml/other")]}, [], [],
        ["the ExternalSecret u (apps/es.yaml:11) reads ml/pinecone#api_key through the SecretStore vault, which the scan did not find: if that is a copy of the credential, refresh it by hand, or scan the store's manifest with it"]),
    "another ExternalSecret writes the same key from elsewhere": ({"m.yaml": [_es("p", "ml", "s-p"), _es("canary", "ml", "s-p", key="ml/canary"), _es("other-key", "ml", "s-p", key="ml/other", secret_key="other")]}, ["p"], [],
        ["the ExternalSecret canary (m.yaml:23) also writes the Secret s-p key api-key, from vault:[secret]ml/canary#api_key, which is not a stated copy of the credential: its next refresh may write the old value back. Check what it copies, and state that copy if it is one"]),
}  # fmt: skip


@pytest.mark.parametrize(
    ("files", "synced", "workloads", "not_handled"), LAYOUTS.values(), ids=LAYOUTS.keys()
)
def test_each_layout_a_scan_gives_is_planned_or_listed_never_dropped(tmp_path, capfd, files, synced, workloads, not_handled):  # fmt: skip
    tree = tmp_path / "tree"
    for name, documents in {"store.yaml": [LAYOUT_STORE], **files}.items():
        if name == "store.yaml" and "apps/es.yaml" in files:
            continue
        (tree / name).parent.mkdir(parents=True, exist_ok=True)
        (tree / name).write_text("---\n".join(documents))
    copies = tmp_path / "copies.toml"
    copies.write_text(
        '[copies]\ncred = ["vault:[secret]ml/pinecone#api_key", "aws-sm:prod/pinecone"]\n'
    )
    path = tmp_path / "graph.json"
    assert main(["scan", str(tree), "--copies", str(copies), "--json", str(path)]) == 0
    capfd.readouterr()
    found = kubernetes.from_graph(json.loads(path.read_text()), "cred", "ml")
    assert found[:2] == (synced, workloads)
    assert [line.split("; what it reads")[0] for line in found[2]] == not_handled


def test_not_handled_lines_keep_their_order_however_many():
    lines = [f"line {n}" for n in range(1, 101)]
    inputs = plan_for(not_handled=lines).inputs
    assert [value for key, value in inputs if key.startswith("not_handled_")] == lines
    assert ("not_handled_007", "line 7") in inputs
    assert ("not_handled_07", "line 7") in plan_for(not_handled=lines[:99]).inputs


def test_what_the_scan_could_not_read_is_listed_up_to_a_bound_then_counted():
    # A large or hostile tree cannot bury the lines that matter under hundreds more.
    unread = [{"file": f"t{n}.yaml", "line": 1, "reader": "k8s.object", "reason": "name is templated\u202e", "text": "{{ x }}"} for n in range(23)]  # fmt: skip
    notes = [
        {"file": "broken.yaml", "kind": "yaml-error"},
        {"file": "app.py", "kind": "syntax-error"},
    ]
    lines = kubernetes._unread({"unresolved": unread, "notes": notes}, set(), lambda a: (a["namespace"], a["name"]), "ml")  # fmt: skip
    assert len(lines) == kubernetes.MAX_UNREAD + 1 == 21
    assert lines[0] == "t0.yaml:1: the scan could not read this (name is templated : {{ x }}); what it reads or makes is not known: check by hand whether it holds the credential"  # fmt: skip
    assert lines[-1] == "4 more entries the scan could not read, which may bear on namespace ml: see `keylineage scan`, and check each by hand"  # fmt: skip
    assert len(kubernetes._unread({"unresolved": unread[:20]}, set(), lambda a: a, "ml")) == 20
    # One is one entry, not one entries.
    one = kubernetes._unread({"unresolved": unread[:21]}, set(), lambda a: a, "ml")
    assert one[-1].startswith(
        "1 more entry the scan could not read, which may bear on namespace ml"
    )


def test_a_note_on_any_file_a_manifest_may_be_is_listed_and_one_on_a_graph_is_not():
    notes = [
        {"file": "x.json", "kind": "too-large"},
        {"file": "chart/templates/d.tpl", "kind": "not-utf8"},
        {"file": "deploy.yml", "kind": "yaml-error"},
        {"file": "graph.json", "kind": "keylineage-output"},
        {"file": "main.tf", "kind": "too-large"},
    ]
    lines = kubernetes._unread({"notes": notes}, set(), lambda a: a, "ml")
    assert [line.split(":")[0] for line in lines] == [
        "x.json",
        "chart/templates/d.tpl",
        "deploy.yml",
    ]


def test_an_entry_that_names_a_secret_is_judged_by_its_own_namespace_not_its_file_s():
    # One file, two documents: the graph shows only the Deployment in `other`, and a Service it does not
    # read names a Secret in the plan's namespace. That document is the plan's, whatever else the file holds.
    document = {
        "nodes": [
            {"id": "workload:.:Deployment/other/d", "attrs": {"namespace": "other"}},
            {"id": "k8s-secret:.:other/t", "attrs": {"namespace": "other"}},
        ],
        "edges": [
            {
                "src": "workload:.:Deployment/other/d",
                "dst": "k8s-secret:.:other/t",
                "kind": "env-from",
                "evidence": [{"file": "mixed.yaml", "line": 9}],
            }
        ],
        "unresolved": [
            {
                "file": "mixed.yaml",
                "line": 30,
                "reader": "k8s.unread-kind",
                "reason": "not read",
                "text": "Service kn: Secret s",
                "candidates": ["k8s-secret:.:ml/s"],
            },
            {
                "file": "mixed.yaml",
                "line": 40,
                "reader": "k8s.unread-kind",
                "reason": "not read",
                "text": "Service unset: Secret s",
                "candidates": ["k8s-secret:.:_/s"],
            },
            {
                "file": "mixed.yaml",
                "line": 50,
                "reader": "eso.templated",
                "reason": "templated",
                "text": "x",
            },
            {
                "file": "here.yaml",
                "line": 5,
                "reader": "eso.ref",
                "reason": "not found",
                "text": "y",
                "candidates": ["k8s-secret:.:other/u"],
            },
        ],
    }
    lines = kubernetes._unread(document, {("ml", "s")}, lambda a: ("ml" if a["namespace"] == "_" else a["namespace"], a["name"]), "ml")  # fmt: skip
    assert [line.split(": ")[0] for line in lines] == ["mixed.yaml:30", "mixed.yaml:40", "2 more unresolved entries elsewhere in the graph, in another namespace or reading other Secrets"]  # fmt: skip


def test_a_not_handled_line_is_bounded_however_many_names_a_graph_gives():
    # A graph edited by hand: one Secret, in another namespace, made by 2,000 ExternalSecrets.
    names = ",".join(f"es-{n:04d}" for n in range(2000))
    document = {
        "nodes": [
            {
                "id": "k8s-secret:.:other/s#k",
                "attrs": {"namespace": "other", "name": "s", "key": "k"},
            }
        ],
        "edges": [
            {
                "src": "vault:[secret]ml/pinecone#api_key",
                "dst": "credential:cred",
                "kind": "copy-of",
            },
            {
                "src": "k8s-secret:.:other/s#k",
                "dst": "vault:[secret]ml/pinecone#api_key",
                "kind": "synced-from",
                "attrs": {"external_secret": names},
                "evidence": [{"file": "m.yaml", "line": 3, "reader": "eso.external-secret"}],
            },
        ],
    }
    # The first names, then a count of the rest: the place and the reason come after them, whole.
    (line,) = kubernetes.from_graph(document, "cred", "ml")[2]
    assert line == "the Secret s, made by the ExternalSecret es-0000, es-0001, es-0002, es-0003, es-0004 and 1995 more (m.yaml:3) in namespace other: plan it on its own (--namespace other); no workload in the graph reads it"  # fmt: skip
    assert kubernetes.from_graph(document | {"edges": [document["edges"][0], document["edges"][1] | {"attrs": {"external_secret": "es-0000,es-0001,es-0002,es-0003,es-0004"}}]}, "cred", "ml")[2][0].startswith("the Secret s, made by the ExternalSecret es-0000, es-0001, es-0002, es-0003, es-0004 (m.yaml:3)")  # fmt: skip
    # However long a line is made, it is cut.
    (cut,) = kubernetes._capped(["x" * 3 * kubernetes.MAX_LINE])
    assert len(cut) == kubernetes.MAX_LINE and cut.endswith("…")


def test_a_namespace_a_graph_names_is_shown_on_one_plain_line():
    # A graph edited by hand: the namespace is shown in the plan, as every other name is, made plain.
    document = {
        "nodes": [
            {
                "id": "k8s-secret:.:ot\u202eher/s#api-key",
                "attrs": {"namespace": "ot\u202eher", "name": "s", "key": "api-key"},
            }
        ],
        "edges": [
            {
                "src": "vault:[secret]ml/pinecone#api_key",
                "dst": "credential:cred",
                "kind": "copy-of",
            },
            {
                "src": "k8s-secret:.:ot\u202eher/s#api-key",
                "dst": "vault:[secret]ml/pinecone#api_key",
                "kind": "synced-from",
                "attrs": {"external_secret": "e"},
                "evidence": [{"file": "m.yaml", "line": 3, "reader": "eso.external-secret"}],
            },
        ],
    }
    found = kubernetes.from_graph(document, "cred", "ml")
    assert found[2] == ["the Secret s, made by the ExternalSecret e (m.yaml:3) in namespace ot her: plan it on its own (--namespace ot her); no workload in the graph reads it"]  # fmt: skip


def test_two_external_secrets_that_fill_one_key_from_one_copy_make_one_edge_naming_both(
    tmp_path, capfd
):
    # One edge, as before names were kept: `who-uses`, `explain` and the diagram show it once.
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "m.yaml").write_text("---\n".join([LAYOUT_STORE, _es("q", "ml", "s-q"), _es("canary", "ml", "s-q"), _reader("d-q", "ml", "s-q")]))  # fmt: skip
    copies = tmp_path / "copies.toml"
    copies.write_text(
        '[copies]\ncred = ["vault:[secret]ml/pinecone#api_key", "aws-sm:prod/pinecone"]\n'
    )
    path = tmp_path / "graph.json"
    assert main(["scan", str(tree), "--copies", str(copies), "--json", str(path)]) == 0
    document = json.loads(path.read_text())
    edges = [e for e in document["edges"] if e["kind"] == "synced-from"]
    assert [(e["attrs"]["external_secret"], len(e["evidence"])) for e in edges] == [("canary,q", 2)]
    assert kubernetes.from_graph(document, "cred", "ml")[:2] == (
        ["canary", "q"],
        ["Deployment/d-q"],
    )
    capfd.readouterr()
    assert main(["who-uses", str(path), "vault:[secret]ml/pinecone#api_key"]) == 0
    shown = capfd.readouterr().out
    assert shown.count("fills  k8s-secret:.:ml/s-q#api-key") == 1, shown


def test_a_graph_that_shows_no_external_secret_says_what_it_does_show(tools, tmp_path, capfd):
    copy = "vault:[secret]ml/nist#api_key"
    document = {
        "$keylineage": "graph",
        "schema": SCHEMA,
        "nodes": [{"id": "k8s-secret:.:ml/nist", "kind": "k8s-secret", "attrs": {"unit": ".", "namespace": "ml", "name": "nist"}}],
        "edges": [
            {"src": copy, "dst": "credential:nist", "kind": "copy-of"},
            {"src": "k8s-secret:.:ml/nist", "dst": copy, "kind": "synced-from", "evidence": [{"file": "vso.yaml", "line": 4, "reader": "vso.vault-secret"}]},
        ],
    }  # fmt: skip
    path = tmp_path / "graph.json"
    path.write_text(json.dumps(document))
    assert main(["rotate", "plan", "kubernetes-sync", "--context", "prod", "--namespace", "ml", "--graph", str(path), "--credential", "nist"]) == 1  # fmt: skip
    said = capfd.readouterr().err
    assert "the graph shows no ExternalSecret in namespace ml that copies nist: nothing for this plan to refresh\n" in said  # fmt: skip
    assert "  not handled: the Secret nist, filled by the Vault Secrets Operator" in said


SCALED_JOB = """apiVersion: keda.sh/v1alpha1
kind: ScaledJob
metadata:
  name: batch
  namespace: ml
spec:
  jobTargetRef:
    template:
      spec:
        initContainers:
          - name: init
            env:
              - name: PLAIN
                value: x
              - name: FROM_MAP
                valueFrom: {configMapKeyRef: {name: settings, key: a}}
              - name: KEY
                valueFrom: {secretKeyRef: {name: s-env, key: api-key}}
        containers:
          - name: c
            envFrom:
              - configMapRef: {name: settings}
              - secretRef: {name: "{{ .Values.secret }}"}
        volumes:
          - name: scratch
            emptyDir: {}
          - name: mounted
            secret: {secretName: s-volume}
          - name: both
            projected:
              sources:
                - configMap: {name: settings}
                - secret: {name: s-projected}
"""


def test_a_kind_not_read_is_recorded_for_each_secret_its_containers_read(tmp_path, capfd):
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "job.yaml").write_text(SCALED_JOB)
    path = tmp_path / "graph.json"
    assert main(["scan", str(tree), "--json", str(path)]) == 0
    capfd.readouterr()
    document = json.loads(path.read_text())
    recorded = sorted((u["line"], u["text"], u.get("candidates", [])) for u in document["unresolved"] if u["reader"] == "k8s.unread-kind")  # fmt: skip
    assert recorded == [
        (18, "ScaledJob batch: Secret s-env", ["k8s-secret:.:ml/s-env"]),
        (23, "ScaledJob batch: Secret {{ .Values.secret }}", []),
        (28, "ScaledJob batch: Secret s-volume", ["k8s-secret:.:ml/s-volume"]),
        (33, "ScaledJob batch: Secret s-projected", ["k8s-secret:.:ml/s-projected"]),
    ]
    # In a plan: what reads a Secret the plan refreshes, or one whose name is not known; not what reads another.
    refreshed = {("ml", "s-env")}
    lines = kubernetes._unread(document | {"unresolved": [*document["unresolved"], {"file": "app.py", "line": 3, "reader": "link.env-binding", "reason": "bound twice", "text": "X"}]}, refreshed, lambda a: (a["namespace"], a["name"]), "ml")  # fmt: skip
    assert [line.split(":")[1] for line in lines[:2]] == ["18", "23"]
    # What reads another Secret is counted, not left out without a word.
    assert lines[2:] == ["2 more unresolved entries elsewhere in the graph, in another namespace or reading other Secrets: see `keylineage scan`"]  # fmt: skip


def test_a_field_a_template_writes_is_said_to_be_one_not_left_empty(tmp_path, capfd):
    # YAML reads `{{ .Values.x }}` unquoted as a mapping: no plain text for the kind, name or Secret.
    templated = """apiVersion: serving.knative.dev/v1
kind: {{ .Values.kind }}
metadata:
  name: {{ .Values.name }}
spec:
  template:
    spec:
      containers:
        - name: c
          envFrom:
            - secretRef: {name: {{ .Values.secret }}}
---
apiVersion: external-secrets.io/v1
kind: ClusterExternalSecret
metadata:
  name: {{ .Values.name }}
"""
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "svc.yaml").write_text(templated)
    path = tmp_path / "graph.json"
    assert main(["scan", str(tree), "--json", str(path)]) == 0
    capfd.readouterr()
    found = sorted((u["reader"], u["reason"], u["text"]) for u in json.loads(path.read_text())["unresolved"])  # fmt: skip
    assert found == [
        (
            "eso.cluster-external-secret",
            "a ClusterExternalSecret is not read: which ExternalSecrets it makes, in which namespaces, is not known",
            "ClusterExternalSecret (templated)",
        ),
        (
            "k8s.unread-kind",
            "a (templated) is not a kind keylineage reads, and it runs containers that read a Secret",
            "(templated) (templated): Secret (templated)",
        ),
    ]


@pytest.mark.parametrize(
    ("strategy", "passes"), [("RollingUpdate", True), ("", True), ("OnDelete", False)]
)
def test_a_daemonset_that_replaces_no_pod_on_a_restart_stops_the_check(strategy, passes):
    plan = plan_for(workload=["daemonset/agent"])

    def answer(pipeline, secret):
        command = pipeline[0]
        if "can-i" in command:
            return True, "yes", ""
        if command[-1] == f"--output=jsonpath={kubectl.STRATEGY}":
            return True, strategy, ""
        return (
            True,
            "prod"
            if command[1] == "config"
            else "/1h//True"
            if "refreshPolicy" in command[-1]
            else "",
            "",
        )

    results = {r.id: r for r in rotate_run.execute(plan, True, answer)}
    assert (results["restartable-1"].status == "ok") is passes


def test_a_plan_s_lines_are_printed_with_what_would_reorder_a_terminal_s_text_blanked(tools, tmp_path, capfd, monkeypatch):  # fmt: skip
    # A plan's inputs never hold such text (`Plan` refuses it); were one to, it is still not printed raw.
    plan = tmp_path / "sync.json"
    planned(capfd, "--out", str(plan))
    built = from_document(json.loads(plan.read_text()))
    monkeypatch.setattr("keylineage.rotate.plan._NOT_SHOWN", re.compile("(?!)"))
    odd = replace(built, inputs=(*built.inputs, ("not_handled_01", "ok\u202eevil\x9b"), ("shared_01", "a\u2060b")))  # fmt: skip
    plan.write_text(json.dumps(odd.document()))
    assert main(["rotate", "check", str(plan)]) == 0
    err = capfd.readouterr().err
    assert "keylineage: not handled: ok evil \n" in err and "keylineage: shared: a b\n" in err
    assert not re.search("[\u202e\x9b\u2060]", err)


def test_an_external_secret_with_a_templated_name_is_neither_refreshed_nor_called_elsewhere():
    document = {
        "nodes": [
            {
                "id": "k8s-secret:.:ml/app#k",
                "kind": "k8s-secret",
                "attrs": {"unit": ".", "namespace": "ml", "name": "app", "key": "k"},
            },
            {"id": "vault:[s]k#f", "kind": "vault", "attrs": {}},
        ],
        "edges": [
            {"src": "vault:[s]k#f", "dst": "credential:c", "kind": "copy-of"},
            {
                "src": "k8s-secret:.:ml/app#k",
                "dst": "vault:[s]k#f",
                "kind": "synced-from",
                "attrs": {"external_secret": "(templated)"},
                "evidence": [
                    {"file": "es.yaml", "line": 4, "reader": "eso.external-secret", "text": ""}
                ],
            },
        ],
    }
    assert kubernetes.from_graph(document, "c", "ml") == ([], [], [])
